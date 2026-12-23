//! Bounded, zero-dependency flat-bytecode frontmatter and expression VM for Astro-style templates.

use std::cmp::Ordering as CmpOrd;
use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, Blake3Hasher};
use serde::{Deserialize, Serialize};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::PropSchema;
use crate::value::TemplateValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLimits {
    pub max_fuel: u64,
    pub max_depth: usize,
    pub max_loop_iterations: usize,
    pub max_allocations: usize,
}
impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000,
            max_depth: 64,
            max_loop_iterations: 10_000,
            max_allocations: 65_536,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateImport {
    pub name: String,
    pub path: String,
    pub span: SourceSpan,
}

pub type HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;

#[derive(Clone, Default)]
pub struct HostRegistry {
    functions: HashMap<String, HostFn>,
}
impl HostRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, name: &str) -> Option<&HostFn> {
        self.functions.get(name)
    }
    pub fn len(&self) -> usize {
        self.functions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }
    pub fn register<F>(&mut self, name: impl Into<String>, f: F) -> &mut Self
    where
        F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static,
    {
        self.functions.insert(name.into(), Arc::new(f));
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
    limits: VmLimits,
    fuel_remaining: u64,
    loop_iterations: usize,
    allocations: usize,
}
impl VmBudget {
    pub const fn new(limits: VmLimits) -> Self {
        Self {
            limits,
            fuel_remaining: limits.max_fuel,
            loop_iterations: 0,
            allocations: 0,
        }
    }
    pub const fn limits(&self) -> VmLimits {
        self.limits
    }
    pub const fn fuel_remaining(&self) -> u64 {
        self.fuel_remaining
    }
    pub const fn fuel_used(&self) -> u64 {
        self.limits.max_fuel.saturating_sub(self.fuel_remaining)
    }
    pub const fn remaining_allocations(&self) -> usize {
        self.limits.max_allocations.saturating_sub(self.allocations)
    }
    pub fn consume_fuel(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
        if self.fuel_remaining == 0 {
            return Err(TemplateError::vm(
                VmErrorKind::FuelExhausted {
                    limit: self.limits.max_fuel,
                },
                sp,
            ));
        }
        self.fuel_remaining -= 1;
        Ok(())
    }
    pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
        self.loop_iterations = self.loop_iterations.saturating_add(1);
        if self.loop_iterations > self.limits.max_loop_iterations {
            return Err(TemplateError::vm(
                VmErrorKind::LoopLimitExceeded {
                    limit: self.limits.max_loop_iterations,
                },
                sp,
            ));
        }
        Ok(())
    }
    pub fn charge_alloc(&mut self, u: usize, sp: SourceSpan) -> Result<(), TemplateError> {
        self.allocations = self.allocations.saturating_add(u);
        if self.allocations > self.limits.max_allocations {
            return Err(TemplateError::vm(
                VmErrorKind::AllocationLimitExceeded {
                    limit: self.limits.max_allocations,
                },
                sp,
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) enum Op {
    Null,
    Bool(bool),
    Const(u32),
    Load(u32),
    Decl { name: u32, is_const: bool },
    Assign(u32),
    PushScope,
    PopScope,
    GetField(u32),
    GetIndex,
    Not,
    Neg,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    MakeList(u32),
    MakeMap(u32),
    Call { name: u32, argc: u32 },
    Jump(u32),
    JumpIfFalse(u32),
    JumpIfFalsePeek(u32),
    JumpIfTruePeek(u32),
    Pop,
    ForInit { target: u32 },
    ForNext { name: u32, is_const: bool, end: u32 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledScript {
    pub(crate) ops: Vec<Op>,
    pub(crate) spans: Vec<SourceSpan>,
    pub(crate) consts: Vec<TemplateValue>,
    pub(crate) names: Vec<String>,
    pub imports: Vec<TemplateImport>,
}

impl CompiledScript {
    pub(crate) fn empty() -> Self {
        Self {
            ops: Vec::new(),
            spans: Vec::new(),
            consts: Vec::new(),
            names: Vec::new(),
            imports: Vec::new(),
        }
    }
    pub(crate) fn first_span(&self) -> SourceSpan {
        self.spans.first().copied().unwrap_or_default()
    }
    pub(crate) fn validate(&self) -> Result<(), TemplateError> {
        let n = self.ops.len();
        if self.spans.len() != n {
            return Err(ib("bytecode span count mismatch", SourceSpan::default()));
        }
        for (pc, op) in self.ops.iter().enumerate() {
            let sp = self.spans[pc];
            match *op {
                Op::Const(i) if (i as usize) >= self.consts.len() => {
                    return Err(ib(format!("constant pool index {i} out of bounds"), sp));
                }
                Op::Load(i)
                | Op::Assign(i)
                | Op::GetField(i)
                | Op::Decl { name: i, .. }
                | Op::Call { name: i, .. }
                    if (i as usize) >= self.names.len() =>
                {
                    return Err(ib(format!("name pool index {i} out of bounds"), sp));
                }
                Op::Jump(t)
                | Op::JumpIfFalse(t)
                | Op::JumpIfFalsePeek(t)
                | Op::JumpIfTruePeek(t)
                | Op::ForInit { target: t }
                    if (t as usize) > n =>
                {
                    return Err(ib(format!("jump target {t} out of bounds"), sp));
                }
                Op::ForNext {
                    name: i, end: t, ..
                } => {
                    if (i as usize) >= self.names.len() {
                        return Err(ib(format!("name pool index {i} out of bounds"), sp));
                    }
                    if (t as usize) > n {
                        return Err(ib(format!("jump target {t} out of bounds"), sp));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

pub(crate) enum Val<'a> {
    Ref(&'a TemplateValue),
    MapRef(&'a HashMap<String, TemplateValue>),
    Own(TemplateValue),
}

impl<'a> Val<'a> {
    pub(crate) fn is_truthy(&self) -> bool {
        match self {
            Self::Ref(v) => v.is_truthy(),
            Self::Own(v) => v.is_truthy(),
            Self::MapRef(m) => !m.is_empty(),
        }
    }
    pub(crate) const fn type_name(&self) -> &'static str {
        match self {
            Self::Ref(v) => v.type_name(),
            Self::Own(v) => v.type_name(),
            Self::MapRef(_) => "map",
        }
    }
    pub(crate) fn as_tv(&self) -> Option<&TemplateValue> {
        match self {
            Self::Ref(v) => Some(v),
            Self::Own(v) => Some(v),
            Self::MapRef(_) => None,
        }
    }
    pub(crate) fn to_display_string(&self) -> String {
        match self {
            Self::Ref(v) => v.to_display_string(),
            Self::Own(v) => v.to_display_string(),
            Self::MapRef(m) => {
                let mut s = String::new();
                TemplateValue::write_map_json(m, &mut s);
                s
            }
        }
    }
    pub(crate) fn to_json_string(&self) -> String {
        match self {
            Self::Ref(v) => v.to_json_string(),
            Self::Own(v) => v.to_json_string(),
            Self::MapRef(m) => {
                let mut s = String::new();
                TemplateValue::write_map_json(m, &mut s);
                s
            }
        }
    }
    fn is_string(&self) -> bool {
        matches!(self.as_tv(), Some(TemplateValue::String(_)))
    }
    fn materialize(self, b: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
        match self {
            Self::Own(v) => Ok(v),
            Self::Ref(v) => {
                b.charge_alloc(v.alloc_weight_capped(b.remaining_allocations()), sp)?;
                Ok(v.clone())
            }
            Self::MapRef(m) => {
                b.charge_alloc(
                    TemplateValue::map_alloc_weight_capped(m, b.remaining_allocations()),
                    sp,
                )?;
                Ok(TemplateValue::Map(m.clone()))
            }
        }
    }
    fn eq_val(&self, other: &Val<'_>) -> bool {
        match (self.as_tv(), other.as_tv()) {
            (Some(TemplateValue::Int(x)), Some(TemplateValue::Float(y)))
            | (Some(TemplateValue::Float(y)), Some(TemplateValue::Int(x))) => (*x as f64) == *y,
            (Some(a), Some(b)) => a == b,
            (None, None) => match (self, other) {
                (Val::MapRef(a), Val::MapRef(b)) => a == b,
                _ => false,
            },
            (None, Some(TemplateValue::Map(b))) => matches!(self, Val::MapRef(a) if *a == b),
            (Some(TemplateValue::Map(b)), None) => matches!(other, Val::MapRef(a) if *a == b),
            _ => false,
        }
    }
    fn get_field(self, f: &str, sp: SourceSpan) -> Result<Val<'a>, TemplateError> {
        match self {
            Self::MapRef(m) | Self::Ref(TemplateValue::Map(m)) => {
                Ok(m.get(f).map_or(Self::Own(TemplateValue::Null), Self::Ref))
            }
            Self::Own(TemplateValue::Map(mut m)) => {
                Ok(Self::Own(m.remove(f).unwrap_or(TemplateValue::Null)))
            }
            Self::Ref(TemplateValue::Null) | Self::Own(TemplateValue::Null) => {
                Ok(Self::Own(TemplateValue::Null))
            }
            Self::Ref(TemplateValue::List(xs)) if f == "length" => {
                Ok(Self::Own(TemplateValue::Int(xs.len() as i64)))
            }
            Self::Own(TemplateValue::List(xs)) if f == "length" => {
                Ok(Self::Own(TemplateValue::Int(xs.len() as i64)))
            }
            Self::Ref(TemplateValue::String(s)) if f == "length" => {
                Ok(Self::Own(TemplateValue::Int(s.len() as i64)))
            }
            Self::Own(TemplateValue::String(s)) if f == "length" => {
                Ok(Self::Own(TemplateValue::Int(s.len() as i64)))
            }
            o => Err(tm(
                format!("cannot access property `{f}` on {}", o.type_name()),
                sp,
            )),
        }
    }
    fn get_index(self, idx: Val<'_>, sp: SourceSpan) -> Result<Val<'a>, TemplateError> {
        match (self, idx.as_tv()) {
            (Self::Ref(TemplateValue::List(xs)), Some(TemplateValue::Int(i))) => {
                Ok(if *i >= 0 && (*i as usize) < xs.len() {
                    Self::Ref(&xs[*i as usize])
                } else {
                    Self::Own(TemplateValue::Null)
                })
            }
            (Self::Own(TemplateValue::List(mut xs)), Some(TemplateValue::Int(i))) => {
                Ok(Self::Own(if *i >= 0 && (*i as usize) < xs.len() {
                    xs.swap_remove(*i as usize)
                } else {
                    TemplateValue::Null
                }))
            }
            (
                Self::MapRef(m) | Self::Ref(TemplateValue::Map(m)),
                Some(TemplateValue::String(k)),
            ) => Ok(m
                .get(k.as_str())
                .map_or(Self::Own(TemplateValue::Null), Self::Ref)),
            (Self::Own(TemplateValue::Map(mut m)), Some(TemplateValue::String(k))) => Ok(
                Self::Own(m.remove(k.as_str()).unwrap_or(TemplateValue::Null)),
            ),
            (Self::Ref(TemplateValue::Null) | Self::Own(TemplateValue::Null), _) => {
                Ok(Self::Own(TemplateValue::Null))
            }
            (v, _) => Err(tm(
                format!("cannot index {} with {}", v.type_name(), idx.type_name()),
                sp,
            )),
        }
    }
}

pub(crate) struct EvalEnv<'a> {
    pub(crate) props: &'a HashMap<String, TemplateValue>,
    pub(crate) prop_schema: Option<&'a PropSchema>,
    pub(crate) scopes: Vec<HashMap<String, (TemplateValue, bool)>>,
}

impl<'a> EvalEnv<'a> {
    pub(crate) fn for_template(
        props: &'a HashMap<String, TemplateValue>,
        prop_schema: &'a PropSchema,
    ) -> Self {
        Self {
            props,
            prop_schema: Some(prop_schema),
            scopes: Vec::new(),
        }
    }
    pub(crate) fn for_expr(env: &'a HashMap<String, TemplateValue>) -> Self {
        Self {
            props: env,
            prop_schema: None,
            scopes: Vec::new(),
        }
    }
    fn lookup<'e>(&'e self, frames: Option<&'e LoopFrame<'e>>, name: &str) -> Option<Val<'e>> {
        let mut cur = frames;
        while let Some(f) = cur {
            if f.item_name == name {
                return Some(Val::Ref(f.item));
            }
            if f.index_name == Some(name) {
                return Some(Val::Ref(&f.index));
            }
            cur = f.parent;
        }
        for sc in self.scopes.iter().rev() {
            if let Some((v, _)) = sc.get(name) {
                return Some(Val::Ref(v));
            }
        }
        match self.prop_schema {
            Some(schema) => schema.lookup(self.props, name),
            None => self.props.get(name).map(Val::Ref),
        }
    }
    fn is_root_const(&self, name: &str) -> bool {
        self.prop_schema.is_some_and(|s| s.is_root_const(name))
    }
}

pub(crate) struct LoopFrame<'a> {
    pub(crate) item_name: &'a str,
    pub(crate) item: &'a TemplateValue,
    pub(crate) index_name: Option<&'a str>,
    pub(crate) index: TemplateValue,
    pub(crate) parent: Option<&'a LoopFrame<'a>>,
}

pub(crate) enum IterSlice<'a> {
    Ref(&'a [TemplateValue]),
    Own(Vec<TemplateValue>),
}
impl IterSlice<'_> {
    pub(crate) fn as_slice(&self) -> &[TemplateValue] {
        match self {
            Self::Ref(s) => s,
            Self::Own(v) => v,
        }
    }
}

pub fn normalize_frontmatter(source: &str) -> String {
    let t = source.trim();
    if t.contains('\r') {
        t.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        t.to_owned()
    }
}
pub fn hash_frontmatter(source: &str) -> Blake3Hash {
    let mut h = Blake3Hasher::new();
    h.update(b"cordis-template-frontmatter-v1\0")
        .update_len_prefixed(normalize_frontmatter(source).as_bytes());
    h.finalize()
}
fn pe(m: impl Into<String>, sp: SourceSpan) -> TemplateError {
    TemplateError::parse(m, sp)
}
fn tm(m: impl Into<String>, sp: SourceSpan) -> TemplateError {
    TemplateError::vm(VmErrorKind::TypeMismatch(m.into()), sp)
}
fn ib(m: impl Into<String>, sp: SourceSpan) -> TemplateError {
    TemplateError::vm(VmErrorKind::InvalidBytecode(m.into()), sp)
}
fn lex(src: &str, base: SourceSpan) -> Result<Vec<(Tok, SourceSpan)>, TemplateError> {
    Lex {
        s: src,
        b: src.as_bytes(),
        i: 0,
        l: base.line,
        c: base.column,
        off: base.offset,
    }
    .run()
}
pub fn compile_frontmatter(src: &str, lim: &VmLimits) -> Result<CompiledScript, TemplateError> {
    let toks = lex(src, SourceSpan::new(1, 1, 0))?;
    let mut c = Compiler::new(&toks, lim.max_depth);
    while *c.pk() != Tok::Eof {
        c.stmt()?;
    }
    Ok(c.finish())
}
pub fn compile_expression(
    src: &str,
    base: SourceSpan,
    lim: &VmLimits,
) -> Result<CompiledScript, TemplateError> {
    let toks = lex(src, base)?;
    if matches!(toks.first().map(|t| &t.0), None | Some(Tok::Eof)) {
        return Err(pe("empty expression", base));
    }
    let mut c = Compiler::new(&toks, lim.max_depth);
    c.expr()?;
    if *c.pk() != Tok::Eof {
        return Err(pe("unexpected trailing token in expression", c.sp()));
    }
    Ok(c.finish())
}
pub(crate) fn run_frontmatter(
    s: &CompiledScript,
    env: &mut EvalEnv<'_>,
    h: &HostRegistry,
    b: &mut VmBudget,
) -> Result<(), TemplateError> {
    if s.ops.is_empty() {
        return Ok(());
    }
    if env.scopes.is_empty() {
        env.scopes.push(HashMap::new());
    }
    let base_scopes = env.scopes.len();
    let (mut pc, mut iters) = (0usize, Vec::<Vec<TemplateValue>>::new());
    while pc < s.ops.len() {
        match run_segment(s, pc, env, None, h, b, true)? {
            SegExit::Done(_) => break,
            SegExit::Mut(next_pc, act) => {
                pc = next_pc;
                match act {
                    MutAct::PushScope(sp) => {
                        if env.scopes.len() - base_scopes >= b.limits().max_depth {
                            return Err(TemplateError::vm(
                                VmErrorKind::DepthExceeded {
                                    limit: b.limits().max_depth,
                                },
                                sp,
                            ));
                        }
                        env.scopes.push(HashMap::new());
                    }
                    MutAct::PopScope(sp) => {
                        if env.scopes.len() <= base_scopes {
                            return Err(ib("scope stack underflow", sp));
                        }
                        env.scopes.pop();
                    }
                    MutAct::Decl(name_idx, is_const, val, sp) => {
                        let name = s
                            .names
                            .get(name_idx as usize)
                            .ok_or_else(|| ib("name index out of bounds", sp))?;
                        if env
                            .scopes
                            .last()
                            .and_then(|sc| sc.get(name))
                            .is_some_and(|v| v.1)
                            || (env.scopes.len() == base_scopes && env.is_root_const(name))
                        {
                            return Err(TemplateError::vm(
                                VmErrorKind::ConstReassignment(name.clone()),
                                sp,
                            ));
                        }
                        if let Some(sc) = env.scopes.last_mut() {
                            sc.insert(name.clone(), (val, is_const));
                        }
                    }
                    MutAct::Assign(name_idx, val, sp) => {
                        let name = s
                            .names
                            .get(name_idx as usize)
                            .ok_or_else(|| ib("name index out of bounds", sp))?;
                        let mut found = false;
                        for sc in env.scopes.iter_mut().rev() {
                            if let Some((slot, is_const)) = sc.get_mut(name) {
                                if *is_const {
                                    return Err(TemplateError::vm(
                                        VmErrorKind::ConstReassignment(name.clone()),
                                        sp,
                                    ));
                                }
                                *slot = val;
                                found = true;
                                break;
                            }
                        }
                        if !found {
                            return Err(TemplateError::vm(
                                if env.is_root_const(name) {
                                    VmErrorKind::ConstReassignment(name.clone())
                                } else {
                                    VmErrorKind::UndefinedVariable(name.clone())
                                },
                                sp,
                            ));
                        }
                    }
                    MutAct::ForInit(mut items, target, sp) => {
                        if items.is_empty() {
                            pc = target as usize;
                        } else {
                            if iters.len() >= b.limits().max_depth {
                                return Err(TemplateError::vm(
                                    VmErrorKind::DepthExceeded {
                                        limit: b.limits().max_depth,
                                    },
                                    sp,
                                ));
                            }
                            items.reverse();
                            iters.push(items);
                        }
                    }
                    MutAct::ForNext(name_idx, is_const, end, sp) => {
                        let name = s
                            .names
                            .get(name_idx as usize)
                            .ok_or_else(|| ib("name index out of bounds", sp))?;
                        let cur = iters
                            .last_mut()
                            .ok_or_else(|| ib("for-loop iterator stack underflow", sp))?;
                        if let Some(val) = cur.pop() {
                            b.charge_loop_iteration(sp)?;
                            if env.scopes.len() - base_scopes >= b.limits().max_depth {
                                return Err(TemplateError::vm(
                                    VmErrorKind::DepthExceeded {
                                        limit: b.limits().max_depth,
                                    },
                                    sp,
                                ));
                            }
                            let mut frame = HashMap::with_capacity(1);
                            frame.insert(name.clone(), (val, is_const));
                            env.scopes.push(frame);
                        } else {
                            iters.pop();
                            pc = end as usize;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
pub(crate) fn eval_script_val<'a>(
    s: &'a CompiledScript,
    env: &'a EvalEnv<'a>,
    frames: Option<&'a LoopFrame<'a>>,
    h: &HostRegistry,
    b: &mut VmBudget,
) -> Result<Val<'a>, TemplateError> {
    match run_segment(s, 0, env, frames, h, b, false)? {
        SegExit::Done(Some(v)) => Ok(v),
        _ => Err(ib("expression did not produce a value", s.first_span())),
    }
}
pub(crate) fn eval_script_expr(
    s: &CompiledScript,
    env: &EvalEnv<'_>,
    frames: Option<&LoopFrame<'_>>,
    h: &HostRegistry,
    b: &mut VmBudget,
) -> Result<TemplateValue, TemplateError> {
    eval_script_val(s, env, frames, h, b)?.materialize(b, s.first_span())
}
pub(crate) fn eval_script_truthy(
    s: &CompiledScript,
    env: &EvalEnv<'_>,
    frames: Option<&LoopFrame<'_>>,
    h: &HostRegistry,
    b: &mut VmBudget,
) -> Result<bool, TemplateError> {
    Ok(eval_script_val(s, env, frames, h, b)?.is_truthy())
}
fn bounded_ref_map_keys(
    m: &HashMap<String, TemplateValue>,
    b: &mut VmBudget,
    sp: SourceSpan,
) -> Result<Vec<TemplateValue>, TemplateError> {
    if m.is_empty() {
        return Ok(Vec::new());
    }
    b.charge_alloc(m.len(), sp)?;
    let cap = b.limits().max_loop_iterations.saturating_add(1);
    let mut ks: Vec<&str> = m.keys().map(String::as_str).collect();
    if ks.len() > cap {
        ks.select_nth_unstable(cap - 1);
        ks.truncate(cap);
    }
    ks.sort_unstable();
    let mut out = Vec::with_capacity(ks.len().min(b.remaining_allocations()));
    for k in ks {
        b.charge_alloc(k.len().max(1), sp)?;
        out.push(TemplateValue::String(k.to_owned()));
    }
    Ok(out)
}
fn bounded_owned_map_keys(
    m: HashMap<String, TemplateValue>,
    b: &mut VmBudget,
    sp: SourceSpan,
) -> Result<Vec<TemplateValue>, TemplateError> {
    if m.is_empty() {
        return Ok(Vec::new());
    }
    b.charge_alloc(m.len(), sp)?;
    let cap = b.limits().max_loop_iterations.saturating_add(1);
    let mut ks: Vec<String> = m.into_keys().collect();
    if ks.len() > cap {
        ks.select_nth_unstable(cap - 1);
        ks.truncate(cap);
    }
    ks.sort_unstable();
    Ok(ks.into_iter().map(TemplateValue::String).collect())
}
pub(crate) fn eval_script_iterable<'a>(
    s: &'a CompiledScript,
    env: &'a EvalEnv<'a>,
    frames: Option<&'a LoopFrame<'a>>,
    h: &HostRegistry,
    b: &mut VmBudget,
    span: SourceSpan,
) -> Result<IterSlice<'a>, TemplateError> {
    match eval_script_val(s, env, frames, h, b)? {
        Val::Ref(TemplateValue::List(xs)) => Ok(IterSlice::Ref(xs.as_slice())),
        Val::Own(TemplateValue::List(xs)) => Ok(IterSlice::Own(xs)),
        Val::Ref(TemplateValue::Map(m)) | Val::MapRef(m) => {
            Ok(IterSlice::Own(bounded_ref_map_keys(m, b, span)?))
        }
        Val::Own(TemplateValue::Map(m)) => Ok(IterSlice::Own(bounded_owned_map_keys(m, b, span)?)),
        other => Err(tm(
            format!("cannot iterate over {}", other.type_name()),
            span,
        )),
    }
}
pub fn eval_expression(
    src: &str,
    env: &HashMap<String, TemplateValue>,
    h: &HostRegistry,
    lim: &VmLimits,
) -> Result<TemplateValue, TemplateError> {
    let script = compile_expression(src, SourceSpan::new(1, 1, 0), lim)?;
    eval_script_expr(
        &script,
        &EvalEnv::for_expr(env),
        None,
        h,
        &mut VmBudget::new(*lim),
    )
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Id(String),
    Int(i64),
    Float(f64),
    Str(String),
    Ch(u8),
    EqEq,
    BangEq,
    LtEq,
    GtEq,
    AndAnd,
    OrOr,
    Eof,
}

struct Lex<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    l: usize,
    c: usize,
    off: usize,
}
impl<'a> Lex<'a> {
    fn sp(&self) -> SourceSpan {
        SourceSpan::new(self.l, self.c, self.off + self.i)
    }
    fn bump(&mut self) -> u8 {
        let ch = self.b[self.i];
        self.i += 1;
        if ch == b'\n' {
            (self.l, self.c) = (self.l + 1, 1);
        } else {
            self.c += 1;
        }
        ch
    }
    fn bump_char(&mut self) -> Option<char> {
        let ch = self.s[self.i..].chars().next()?;
        self.i += ch.len_utf8();
        if ch == '\n' {
            (self.l, self.c) = (self.l + 1, 1);
        } else {
            self.c += 1;
        }
        Some(ch)
    }
    fn take(&mut self, p: fn(u8) -> bool) -> &'a str {
        let st = self.i;
        while self.i < self.b.len() && p(self.b[self.i]) {
            self.bump();
        }
        &self.s[st..self.i]
    }
    fn run(mut self) -> Result<Vec<(Tok, SourceSpan)>, TemplateError> {
        let mut out = Vec::new();
        while self.i < self.b.len() {
            let (cur_sp, ch) = (self.sp(), self.b[self.i]);
            if ch.is_ascii_whitespace() {
                self.bump();
                continue;
            }
            if ch == b'/' && self.b.get(self.i + 1) == Some(&b'/') {
                self.take(|x| x != b'\n');
                continue;
            }
            if ch == b'/' && self.b.get(self.i + 1) == Some(&b'*') {
                self.bump();
                self.bump();
                let mut ok = false;
                while self.i + 1 < self.b.len() {
                    if self.b[self.i] == b'*' && self.b[self.i + 1] == b'/' {
                        self.bump();
                        self.bump();
                        ok = true;
                        break;
                    }
                    self.bump();
                }
                if !ok {
                    return Err(pe("unterminated block comment", cur_sp));
                }
                continue;
            }
            let k = match ch {
                b'"' | b'\'' => {
                    let (q, mut s, mut ok) = (self.bump(), String::new(), false);
                    let mut seg = self.i;
                    while self.i < self.b.len() {
                        let x = self.b[self.i];
                        if x == q {
                            s.push_str(&self.s[seg..self.i]);
                            self.bump();
                            ok = true;
                            break;
                        }
                        if x == b'\\' {
                            s.push_str(&self.s[seg..self.i]);
                            self.bump();
                            let Some(esc) = self.bump_char() else {
                                return Err(pe("unterminated string escape", cur_sp));
                            };
                            s.push(match esc {
                                'n' => '\n',
                                'r' => '\r',
                                't' => '\t',
                                '\\' => '\\',
                                '"' => '"',
                                '\'' => '\'',
                                '0' => '\0',
                                o => o,
                            });
                            seg = self.i;
                        } else if x < 0x80 {
                            self.bump();
                        } else if self.bump_char().is_none() {
                            return Err(pe("invalid utf-8", cur_sp));
                        }
                    }
                    if !ok {
                        return Err(pe("unterminated string literal", cur_sp));
                    }
                    Tok::Str(s)
                }
                b'0'..=b'9' => {
                    let st = self.i;
                    self.take(|x| x.is_ascii_digit());
                    let fl = self.b.get(self.i) == Some(&b'.')
                        && self.b.get(self.i + 1).is_some_and(u8::is_ascii_digit);
                    if fl {
                        self.bump();
                        self.take(|x| x.is_ascii_digit());
                    }
                    let raw = &self.s[st..self.i];
                    if fl {
                        Tok::Float(
                            raw.parse()
                                .map_err(|_| pe(format!("invalid float `{raw}`"), cur_sp))?,
                        )
                    } else {
                        Tok::Int(
                            raw.parse()
                                .map_err(|_| pe(format!("invalid int `{raw}`"), cur_sp))?,
                        )
                    }
                }
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => Tok::Id(
                    self.take(|x| x.is_ascii_alphanumeric() || x == b'_')
                        .to_owned(),
                ),
                _ => {
                    self.bump();
                    match (ch, self.b.get(self.i).copied()) {
                        (b'=', Some(b'=')) => {
                            self.bump();
                            if self.b.get(self.i) == Some(&b'=') {
                                self.bump();
                            }
                            Tok::EqEq
                        }
                        (b'!', Some(b'=')) => {
                            self.bump();
                            if self.b.get(self.i) == Some(&b'=') {
                                self.bump();
                            }
                            Tok::BangEq
                        }
                        (b'<', Some(b'=')) => {
                            self.bump();
                            Tok::LtEq
                        }
                        (b'>', Some(b'=')) => {
                            self.bump();
                            Tok::GtEq
                        }
                        (b'&', Some(b'&')) => {
                            self.bump();
                            Tok::AndAnd
                        }
                        (b'|', Some(b'|')) => {
                            self.bump();
                            Tok::OrOr
                        }
                        (
                            b'(' | b')' | b'{' | b'}' | b'[' | b']' | b',' | b':' | b'?' | b';'
                            | b'.' | b'=' | b'+' | b'-' | b'*' | b'/' | b'%' | b'!' | b'<' | b'>',
                            _,
                        ) => Tok::Ch(ch),
                        _ => {
                            return Err(pe(
                                format!("unexpected character `{}`", ch as char),
                                cur_sp,
                            ));
                        }
                    }
                }
            };
            out.push((k, cur_sp));
        }
        out.push((Tok::Eof, self.sp()));
        Ok(out)
    }
}

struct Compiler<'a> {
    toks: &'a [(Tok, SourceSpan)],
    pos: usize,
    depth: usize,
    max_depth: usize,
    ops: Vec<Op>,
    spans: Vec<SourceSpan>,
    consts: Vec<TemplateValue>,
    names: Vec<String>,
    imports: Vec<TemplateImport>,
}

impl<'a> Compiler<'a> {
    fn new(toks: &'a [(Tok, SourceSpan)], max_depth: usize) -> Self {
        Self {
            toks,
            pos: 0,
            depth: 0,
            max_depth,
            ops: Vec::new(),
            spans: Vec::new(),
            consts: Vec::new(),
            names: Vec::new(),
            imports: Vec::new(),
        }
    }
    fn finish(self) -> CompiledScript {
        CompiledScript {
            ops: self.ops,
            spans: self.spans,
            consts: self.consts,
            names: self.names,
            imports: self.imports,
        }
    }
    fn pk(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)].0
    }
    fn sp(&self) -> SourceSpan {
        self.toks[self.pos.min(self.toks.len() - 1)].1
    }
    fn next(&mut self) -> (&Tok, SourceSpan) {
        let idx = self.pos.min(self.toks.len() - 1);
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        (&self.toks[idx].0, self.toks[idx].1)
    }
    fn eat_ch(&mut self, c: u8) -> bool {
        if *self.pk() == Tok::Ch(c) {
            self.next();
            true
        } else {
            false
        }
    }
    fn eat_kw(&mut self, kw: &str) -> bool {
        if matches!(self.pk(), Tok::Id(s) if s == kw) {
            self.next();
            true
        } else {
            false
        }
    }
    fn expect_ch(&mut self, c: u8, m: &str) -> Result<SourceSpan, TemplateError> {
        if *self.pk() == Tok::Ch(c) {
            Ok(self.next().1)
        } else {
            Err(pe(m, self.sp()))
        }
    }
    fn expect_id(&mut self, m: &str) -> Result<(String, SourceSpan), TemplateError> {
        let sp = self.sp();
        match self.next().0 {
            Tok::Id(s) => Ok((s.clone(), sp)),
            _ => Err(pe(m, sp)),
        }
    }
    fn dive<T>(
        &mut self,
        sp: SourceSpan,
        f: impl FnOnce(&mut Self) -> Result<T, TemplateError>,
    ) -> Result<T, TemplateError> {
        if self.depth >= self.max_depth {
            return Err(TemplateError::vm(
                VmErrorKind::DepthExceeded {
                    limit: self.max_depth,
                },
                sp,
            ));
        }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }
    fn emit(&mut self, op: Op, sp: SourceSpan) -> usize {
        let pc = self.ops.len();
        self.ops.push(op);
        self.spans.push(sp);
        pc
    }
    fn cur_pc(&self, sp: SourceSpan) -> Result<u32, TemplateError> {
        u32::try_from(self.ops.len()).map_err(|_| ib("bytecode length overflow", sp))
    }
    fn patch(&mut self, pc: usize, sp: SourceSpan) -> Result<(), TemplateError> {
        let tgt = self.cur_pc(sp)?;
        match &mut self.ops[pc] {
            Op::Jump(t)
            | Op::JumpIfFalse(t)
            | Op::JumpIfFalsePeek(t)
            | Op::JumpIfTruePeek(t)
            | Op::ForInit { target: t }
            | Op::ForNext { end: t, .. } => *t = tgt,
            _ => return Err(ib("invalid jump patch target", sp)),
        }
        Ok(())
    }
    fn name(&mut self, s: &str, sp: SourceSpan) -> Result<u32, TemplateError> {
        if let Some(i) = self.names.iter().position(|x| x == s) {
            return u32::try_from(i).map_err(|_| ib("name pool overflow", sp));
        }
        let i = u32::try_from(self.names.len()).map_err(|_| ib("name pool overflow", sp))?;
        self.names.push(s.to_owned());
        Ok(i)
    }
    fn konst(&mut self, v: TemplateValue, sp: SourceSpan) -> Result<u32, TemplateError> {
        let i = u32::try_from(self.consts.len()).map_err(|_| ib("constant pool overflow", sp))?;
        self.consts.push(v);
        Ok(i)
    }
    fn stmt(&mut self) -> Result<(), TemplateError> {
        let sp = self.sp();
        if self.eat_ch(b';') {
            return Ok(());
        }
        if *self.pk() == Tok::Ch(b'{') {
            return self.block();
        }
        if self.eat_kw("import") {
            let (name, _) = self.expect_id("expected import identifier")?;
            if !self.eat_kw("from") {
                return Err(pe("expected `from` in import", self.sp()));
            }
            let (Tok::Str(path), _) = self.next() else {
                return Err(pe("expected string path in import", self.sp()));
            };
            let path = path.clone();
            self.eat_ch(b';');
            self.imports.push(TemplateImport {
                name,
                path,
                span: sp,
            });
            return Ok(());
        }
        if let Some(is_const) = if self.eat_kw("const") {
            Some(true)
        } else if self.eat_kw("let") {
            Some(false)
        } else {
            None
        } {
            let (name, nsp) = self.expect_id("expected variable name")?;
            self.expect_ch(b'=', "expected `=` in declaration")?;
            self.dive(nsp, Self::expr)?;
            self.eat_ch(b';');
            let ni = self.name(&name, nsp)?;
            self.emit(Op::Decl { name: ni, is_const }, nsp);
            return Ok(());
        }
        if self.eat_kw("if") {
            return self.dive(sp, |c| {
                let p = c.eat_ch(b'(');
                c.expr()?;
                if p {
                    c.expect_ch(b')', "expected `)`")?;
                }
                let j_else = c.emit(Op::JumpIfFalse(0), sp);
                c.block()?;
                if c.eat_kw("else") {
                    let j_end = c.emit(Op::Jump(0), sp);
                    c.patch(j_else, sp)?;
                    if matches!(c.pk(), Tok::Id(s) if s == "if") {
                        c.stmt()?;
                    } else {
                        c.block()?;
                    }
                    c.patch(j_end, sp)?;
                } else {
                    c.patch(j_else, sp)?;
                }
                Ok(())
            });
        }
        if self.eat_kw("for") {
            return self.dive(sp, |c| {
                let p = c.eat_ch(b'(');
                let is_const = if c.eat_kw("const") {
                    true
                } else {
                    c.eat_kw("let");
                    false
                };
                let (item, isp) = c.expect_id("expected loop variable")?;
                if !c.eat_kw("in") {
                    return Err(pe("expected `in` in for loop", c.sp()));
                }
                c.expr()?;
                if p {
                    c.expect_ch(b')', "expected `)`")?;
                }
                let ni = c.name(&item, isp)?;
                let j_init = c.emit(Op::ForInit { target: 0 }, sp);
                let loop_start = c.cur_pc(sp)?;
                let j_next = c.emit(
                    Op::ForNext {
                        name: ni,
                        is_const,
                        end: 0,
                    },
                    sp,
                );
                c.block()?;
                c.emit(Op::PopScope, sp);
                c.emit(Op::Jump(loop_start), sp);
                c.patch(j_init, sp)?;
                c.patch(j_next, sp)?;
                Ok(())
            });
        }
        if let Tok::Id(name) = self.pk().clone()
            && self
                .toks
                .get(self.pos + 1)
                .is_some_and(|t| t.0 == Tok::Ch(b'='))
        {
            self.next();
            self.next();
            self.dive(sp, Self::expr)?;
            self.eat_ch(b';');
            let ni = self.name(&name, sp)?;
            self.emit(Op::Assign(ni), sp);
            return Ok(());
        }
        self.dive(sp, Self::expr)?;
        self.eat_ch(b';');
        self.emit(Op::Pop, sp);
        Ok(())
    }
    fn block(&mut self) -> Result<(), TemplateError> {
        let sp = self.expect_ch(b'{', "expected `{`")?;
        self.dive(sp, |c| {
            c.emit(Op::PushScope, sp);
            while !matches!(c.pk(), Tok::Ch(b'}') | Tok::Eof) {
                c.stmt()?;
            }
            let esp = c.expect_ch(b'}', "unclosed `{`")?;
            c.emit(Op::PopScope, esp);
            Ok(())
        })
    }
    fn expr(&mut self) -> Result<(), TemplateError> {
        self.binop(0)?;
        if self.eat_ch(b'?') {
            let sp = self.sp();
            self.dive(sp, |c| {
                let j_else = c.emit(Op::JumpIfFalse(0), sp);
                c.expr()?;
                c.expect_ch(b':', "expected `:` in ternary expression")?;
                let j_end = c.emit(Op::Jump(0), sp);
                c.patch(j_else, sp)?;
                c.expr()?;
                c.patch(j_end, sp)
            })?;
        }
        Ok(())
    }
    fn binop(&mut self, prec: u8) -> Result<(), TemplateError> {
        if prec == 6 {
            return self.unary();
        }
        self.binop(prec + 1)?;
        while matches!(
            (prec, self.pk()),
            (0, Tok::OrOr)
                | (1, Tok::AndAnd)
                | (2, Tok::EqEq | Tok::BangEq)
                | (3, Tok::Ch(b'<' | b'>') | Tok::LtEq | Tok::GtEq)
                | (4, Tok::Ch(b'+' | b'-'))
                | (5, Tok::Ch(b'*' | b'/' | b'%'))
        ) {
            let (op, sp) = (self.pk().clone(), self.next().1);
            if matches!(op, Tok::OrOr | Tok::AndAnd) {
                let j = self.emit(
                    if op == Tok::OrOr {
                        Op::JumpIfTruePeek(0)
                    } else {
                        Op::JumpIfFalsePeek(0)
                    },
                    sp,
                );
                self.binop(prec + 1)?;
                self.patch(j, sp)?;
                continue;
            }
            self.binop(prec + 1)?;
            let code = match op {
                Tok::EqEq => Op::Eq,
                Tok::BangEq => Op::Ne,
                Tok::Ch(b'<') => Op::Lt,
                Tok::LtEq => Op::Le,
                Tok::Ch(b'>') => Op::Gt,
                Tok::GtEq => Op::Ge,
                Tok::Ch(b'+') => Op::Add,
                Tok::Ch(b'-') => Op::Sub,
                Tok::Ch(b'*') => Op::Mul,
                Tok::Ch(b'/') => Op::Div,
                _ => Op::Rem,
            };
            self.emit(code, sp);
        }
        Ok(())
    }
    fn unary(&mut self) -> Result<(), TemplateError> {
        if let Tok::Ch(op @ (b'!' | b'-')) = *self.pk() {
            let sp = self.next().1;
            self.dive(sp, Self::unary)?;
            self.emit(if op == b'!' { Op::Not } else { Op::Neg }, sp);
            return Ok(());
        }
        self.postfix()
    }
    fn postfix(&mut self) -> Result<(), TemplateError> {
        self.primary()?;
        loop {
            if self.eat_ch(b'.') {
                let (field, sp) = self.expect_id("expected property name after `.`")?;
                let ni = self.name(&field, sp)?;
                self.emit(Op::GetField(ni), sp);
            } else if self.eat_ch(b'[') {
                let sp = self.sp();
                self.dive(sp, Self::expr)?;
                self.expect_ch(b']', "expected `]`")?;
                self.emit(Op::GetIndex, sp);
            } else {
                break;
            }
        }
        Ok(())
    }
    fn expr_list(&mut self, end: u8, err: &str) -> Result<u32, TemplateError> {
        let mut n = 0u32;
        while !matches!(self.pk(), Tok::Ch(c) if *c == end) && *self.pk() != Tok::Eof {
            self.expr()?;
            n = n
                .checked_add(1)
                .ok_or_else(|| ib("expression list overflow", self.sp()))?;
            if !self.eat_ch(b',') {
                break;
            }
        }
        self.expect_ch(end, err)?;
        Ok(n)
    }
    fn primary(&mut self) -> Result<(), TemplateError> {
        let (tok, sp) = (self.pk().clone(), self.sp());
        self.next();
        match tok {
            Tok::Int(n) => {
                let ci = self.konst(TemplateValue::Int(n), sp)?;
                self.emit(Op::Const(ci), sp);
            }
            Tok::Float(f) => {
                let ci = self.konst(TemplateValue::Float(f), sp)?;
                self.emit(Op::Const(ci), sp);
            }
            Tok::Str(s) => {
                let ci = self.konst(TemplateValue::String(s), sp)?;
                self.emit(Op::Const(ci), sp);
            }
            Tok::Id(name) => match name.as_str() {
                "null" => {
                    self.emit(Op::Null, sp);
                }
                "true" => {
                    self.emit(Op::Bool(true), sp);
                }
                "false" => {
                    self.emit(Op::Bool(false), sp);
                }
                _ if self.eat_ch(b'(') => {
                    let argc = self.dive(sp, |c| c.expr_list(b')', "expected `)`"))?;
                    let ni = self.name(&name, sp)?;
                    self.emit(Op::Call { name: ni, argc }, sp);
                }
                _ => {
                    let ni = self.name(&name, sp)?;
                    self.emit(Op::Load(ni), sp);
                }
            },
            Tok::Ch(b'(') => {
                self.dive(sp, Self::expr)?;
                self.expect_ch(b')', "expected `)`")?;
            }
            Tok::Ch(b'[') => {
                let count = self.dive(sp, |c| c.expr_list(b']', "expected `]`"))?;
                self.emit(Op::MakeList(count), sp);
            }
            Tok::Ch(b'{') => self.dive(sp, |c| {
                let mut count = 0u32;
                while !matches!(c.pk(), Tok::Ch(b'}') | Tok::Eof) {
                    let (kt, ksp) = (c.pk().clone(), c.sp());
                    c.next();
                    let (Tok::Id(k) | Tok::Str(k)) = kt else {
                        return Err(pe("expected map key", ksp));
                    };
                    c.expect_ch(b':', "expected `:` in map literal")?;
                    let ki = c.konst(TemplateValue::String(k), ksp)?;
                    c.emit(Op::Const(ki), ksp);
                    c.expr()?;
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| ib("map literal overflow", ksp))?;
                    if !c.eat_ch(b',') {
                        break;
                    }
                }
                c.expect_ch(b'}', "expected `}`")?;
                c.emit(Op::MakeMap(count), sp);
                Ok(())
            })?,
            _ => return Err(pe("unexpected token in expression", sp)),
        }
        Ok(())
    }
}

enum MutAct {
    PushScope(SourceSpan),
    PopScope(SourceSpan),
    Decl(u32, bool, TemplateValue, SourceSpan),
    Assign(u32, TemplateValue, SourceSpan),
    ForInit(Vec<TemplateValue>, u32, SourceSpan),
    ForNext(u32, bool, u32, SourceSpan),
}

enum SegExit<'a> {
    Done(Option<Val<'a>>),
    Mut(usize, MutAct),
}

fn pop<'a>(st: &mut Vec<Val<'a>>, sp: SourceSpan) -> Result<Val<'a>, TemplateError> {
    st.pop().ok_or_else(|| ib("value stack underflow", sp))
}
fn run_segment<'a>(
    s: &'a CompiledScript,
    mut pc: usize,
    env: &'a EvalEnv<'a>,
    frames: Option<&'a LoopFrame<'a>>,
    hosts: &HostRegistry,
    b: &mut VmBudget,
    allow_stmt: bool,
) -> Result<SegExit<'a>, TemplateError> {
    let mut st: Vec<Val<'a>> = Vec::with_capacity(8);
    while pc < s.ops.len() {
        let sp = *s
            .spans
            .get(pc)
            .ok_or_else(|| ib("missing span", SourceSpan::default()))?;
        b.consume_fuel(sp)?;
        let op = &s.ops[pc];
        pc += 1;
        match *op {
            Op::Null => st.push(Val::Own(TemplateValue::Null)),
            Op::Bool(v) => st.push(Val::Own(TemplateValue::Bool(v))),
            Op::Const(i) => st.push(Val::Ref(
                s.consts
                    .get(i as usize)
                    .ok_or_else(|| ib("constant index out of bounds", sp))?,
            )),
            Op::Load(i) => {
                let name = s
                    .names
                    .get(i as usize)
                    .ok_or_else(|| ib("name index out of bounds", sp))?;
                let v = env.lookup(frames, name).ok_or_else(|| {
                    TemplateError::vm(VmErrorKind::UndefinedVariable(name.clone()), sp)
                })?;
                st.push(v);
            }
            Op::GetField(i) => {
                let name = s
                    .names
                    .get(i as usize)
                    .ok_or_else(|| ib("name index out of bounds", sp))?;
                let base = pop(&mut st, sp)?;
                st.push(base.get_field(name, sp)?);
            }
            Op::GetIndex => {
                let idx = pop(&mut st, sp)?;
                let base = pop(&mut st, sp)?;
                st.push(base.get_index(idx, sp)?);
            }
            Op::Not => {
                let v = pop(&mut st, sp)?;
                st.push(Val::Own(TemplateValue::Bool(!v.is_truthy())));
            }
            Op::Neg => {
                let v = pop(&mut st, sp)?;
                let res = match v.as_tv() {
                    Some(TemplateValue::Int(n)) => TemplateValue::Int(n.wrapping_neg()),
                    Some(TemplateValue::Float(f)) => TemplateValue::Float(-*f),
                    _ => return Err(tm(format!("cannot negate {}", v.type_name()), sp)),
                };
                st.push(Val::Own(res));
            }
            Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Rem => {
                let r = pop(&mut st, sp)?;
                let l = pop(&mut st, sp)?;
                st.push(Val::Own(eval_arith(op, &l, &r, b, sp)?));
            }
            Op::Eq | Op::Ne => {
                let r = pop(&mut st, sp)?;
                let l = pop(&mut st, sp)?;
                st.push(Val::Own(TemplateValue::Bool(
                    l.eq_val(&r) == (*op == Op::Eq),
                )));
            }
            Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                let r = pop(&mut st, sp)?;
                let l = pop(&mut st, sp)?;
                let ord = val_cmp(&l, &r, sp)?;
                st.push(Val::Own(TemplateValue::Bool(match *op {
                    Op::Lt => ord.is_lt(),
                    Op::Le => ord.is_le(),
                    Op::Gt => ord.is_gt(),
                    _ => ord.is_ge(),
                })));
            }
            Op::MakeList(n) => {
                let n = n as usize;
                if st.len() < n {
                    return Err(ib("list stack underflow", sp));
                }
                let start = st.len() - n;
                let mut xs = Vec::with_capacity(n);
                for v in st.drain(start..) {
                    xs.push(v.materialize(b, sp)?);
                }
                b.charge_alloc(xs.len().max(1), sp)?;
                st.push(Val::Own(TemplateValue::List(xs)));
            }
            Op::MakeMap(n) => {
                let pairs = n as usize;
                let need = pairs
                    .checked_mul(2)
                    .ok_or_else(|| ib("map size overflow", sp))?;
                if st.len() < need {
                    return Err(ib("map stack underflow", sp));
                }
                let start = st.len() - need;
                let mut m = HashMap::with_capacity(pairs);
                {
                    let mut it = st.drain(start..);
                    while let Some(k) = it.next() {
                        let v = it.next().ok_or_else(|| ib("map pair mismatch", sp))?;
                        let key = match k {
                            Val::Ref(TemplateValue::String(s)) => s.clone(),
                            Val::Own(TemplateValue::String(s)) => s,
                            _ => return Err(ib("non-string map key", sp)),
                        };
                        m.insert(key, v.materialize(b, sp)?);
                    }
                }
                b.charge_alloc(m.len().max(1), sp)?;
                st.push(Val::Own(TemplateValue::Map(m)));
            }
            Op::Call { name, argc } => {
                let argc = argc as usize;
                if st.len() < argc {
                    return Err(ib("call stack underflow", sp));
                }
                let fname = s
                    .names
                    .get(name as usize)
                    .ok_or_else(|| ib("name index out of bounds", sp))?;
                let start = st.len() - argc;
                let mut args = Vec::with_capacity(argc);
                for v in st.drain(start..) {
                    args.push(v.materialize(b, sp)?);
                }
                let f = hosts.get(fname).ok_or_else(|| {
                    TemplateError::vm(VmErrorKind::UnknownHostFunction(fname.clone()), sp)
                })?;
                let res =
                    f(&args).map_err(|m| TemplateError::vm(VmErrorKind::HostCallFailed(m), sp))?;
                b.charge_alloc(res.alloc_weight_capped(b.remaining_allocations()), sp)?;
                st.push(Val::Own(res));
            }
            Op::Jump(t) => {
                let t = t as usize;
                if t > s.ops.len() {
                    return Err(ib("jump out of bounds", sp));
                }
                pc = t;
            }
            Op::JumpIfFalse(t) => {
                let t = t as usize;
                if t > s.ops.len() {
                    return Err(ib("jump out of bounds", sp));
                }
                if !pop(&mut st, sp)?.is_truthy() {
                    pc = t;
                }
            }
            Op::JumpIfFalsePeek(t) => {
                let t = t as usize;
                if t > s.ops.len() {
                    return Err(ib("jump out of bounds", sp));
                }
                let top = st.last().ok_or_else(|| ib("value stack underflow", sp))?;
                if !top.is_truthy() {
                    pc = t;
                } else {
                    st.pop();
                }
            }
            Op::JumpIfTruePeek(t) => {
                let t = t as usize;
                if t > s.ops.len() {
                    return Err(ib("jump out of bounds", sp));
                }
                let top = st.last().ok_or_else(|| ib("value stack underflow", sp))?;
                if top.is_truthy() {
                    pc = t;
                } else {
                    st.pop();
                }
            }
            Op::Pop => {
                pop(&mut st, sp)?;
            }
            Op::PushScope => {
                if !allow_stmt || !st.is_empty() {
                    return Err(ib("unexpected PushScope", sp));
                }
                return Ok(SegExit::Mut(pc, MutAct::PushScope(sp)));
            }
            Op::PopScope => {
                if !allow_stmt || !st.is_empty() {
                    return Err(ib("unexpected PopScope", sp));
                }
                return Ok(SegExit::Mut(pc, MutAct::PopScope(sp)));
            }
            Op::Decl { name, is_const } => {
                if !allow_stmt {
                    return Err(ib("unexpected Decl", sp));
                }
                let v = pop(&mut st, sp)?.materialize(b, sp)?;
                if !st.is_empty() {
                    return Err(ib("unbalanced stack at Decl", sp));
                }
                return Ok(SegExit::Mut(pc, MutAct::Decl(name, is_const, v, sp)));
            }
            Op::Assign(name) => {
                if !allow_stmt {
                    return Err(ib("unexpected Assign", sp));
                }
                let v = pop(&mut st, sp)?.materialize(b, sp)?;
                if !st.is_empty() {
                    return Err(ib("unbalanced stack at Assign", sp));
                }
                return Ok(SegExit::Mut(pc, MutAct::Assign(name, v, sp)));
            }
            Op::ForInit { target } => {
                if !allow_stmt {
                    return Err(ib("unexpected ForInit", sp));
                }
                if (target as usize) > s.ops.len() {
                    return Err(ib("jump out of bounds", sp));
                }
                let iter_v = pop(&mut st, sp)?;
                if !st.is_empty() {
                    return Err(ib("unbalanced stack at ForInit", sp));
                }
                let cap = b.limits().max_loop_iterations.saturating_add(1);
                let items = match iter_v {
                    Val::Ref(TemplateValue::List(xs)) => {
                        let n = xs.len().min(cap);
                        let mut out = Vec::with_capacity(n.min(b.remaining_allocations()));
                        for item in xs.iter().take(n) {
                            b.charge_alloc(
                                item.alloc_weight_capped(b.remaining_allocations()),
                                sp,
                            )?;
                            out.push(item.clone());
                        }
                        out
                    }
                    Val::Own(TemplateValue::List(mut xs)) => {
                        xs.truncate(cap);
                        xs
                    }
                    Val::Ref(TemplateValue::Map(m)) | Val::MapRef(m) => {
                        bounded_ref_map_keys(m, b, sp)?
                    }
                    Val::Own(TemplateValue::Map(m)) => bounded_owned_map_keys(m, b, sp)?,
                    other => {
                        return Err(tm(format!("cannot iterate over {}", other.type_name()), sp));
                    }
                };
                return Ok(SegExit::Mut(pc, MutAct::ForInit(items, target, sp)));
            }
            Op::ForNext {
                name,
                is_const,
                end,
            } => {
                if !allow_stmt || !st.is_empty() {
                    return Err(ib("unexpected ForNext", sp));
                }
                if (end as usize) > s.ops.len() {
                    return Err(ib("jump out of bounds", sp));
                }
                return Ok(SegExit::Mut(pc, MutAct::ForNext(name, is_const, end, sp)));
            }
        }
    }
    Ok(SegExit::Done(if st.len() == 1 {
        st.pop()
    } else if st.is_empty() {
        None
    } else {
        return Err(ib(
            "unbalanced value stack at end of script",
            s.first_span(),
        ));
    }))
}
fn as_f64(v: &Val<'_>, sp: SourceSpan) -> Result<f64, TemplateError> {
    match v.as_tv() {
        Some(TemplateValue::Int(n)) => Ok(*n as f64),
        Some(TemplateValue::Float(f)) => Ok(*f),
        _ => Err(tm(format!("expected number, got {}", v.type_name()), sp)),
    }
}
fn eval_arith(
    op: &Op,
    l: &Val<'_>,
    r: &Val<'_>,
    b: &mut VmBudget,
    sp: SourceSpan,
) -> Result<TemplateValue, TemplateError> {
    if *op == Op::Add && (l.is_string() || r.is_string()) {
        let s = format!("{}{}", l.to_display_string(), r.to_display_string());
        b.charge_alloc(s.len().max(1), sp)?;
        return Ok(TemplateValue::String(s));
    }
    if let (Some(TemplateValue::Int(x)), Some(TemplateValue::Int(y))) = (l.as_tv(), r.as_tv()) {
        return Ok(TemplateValue::Int(match op {
            Op::Add => x.wrapping_add(*y),
            Op::Sub => x.wrapping_sub(*y),
            Op::Mul => x.wrapping_mul(*y),
            Op::Div if *y != 0 => x.wrapping_div(*y),
            Op::Rem if *y != 0 => x.wrapping_rem(*y),
            _ => return Err(TemplateError::vm(VmErrorKind::DivisionByZero, sp)),
        }));
    }
    let (af, bf) = (as_f64(l, sp)?, as_f64(r, sp)?);
    if matches!(op, Op::Div | Op::Rem) && bf == 0.0 {
        return Err(TemplateError::vm(VmErrorKind::DivisionByZero, sp));
    }
    Ok(TemplateValue::Float(match op {
        Op::Add => af + bf,
        Op::Sub => af - bf,
        Op::Mul => af * bf,
        Op::Div => af / bf,
        _ => af % bf,
    }))
}
fn val_cmp(a: &Val<'_>, b: &Val<'_>, sp: SourceSpan) -> Result<CmpOrd, TemplateError> {
    match (a.as_tv(), b.as_tv()) {
        (Some(TemplateValue::Int(x)), Some(TemplateValue::Int(y))) => Ok(x.cmp(y)),
        (Some(TemplateValue::String(x)), Some(TemplateValue::String(y))) => Ok(x.cmp(y)),
        (
            Some(TemplateValue::Int(_) | TemplateValue::Float(_)),
            Some(TemplateValue::Int(_) | TemplateValue::Float(_)),
        ) => as_f64(a, sp)?
            .partial_cmp(&as_f64(b, sp)?)
            .ok_or_else(|| tm("cannot compare NaN", sp)),
        _ => Err(tm(
            format!("cannot compare {} and {}", a.type_name(), b.type_name()),
            sp,
        )),
    }
}
