use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::readers::{
    ReaderError, read_npm_graph, read_npm_state, read_pnpm_hoisted_graph, read_pnpm_hoisted_state,
    read_pnpm_isolated_graph, read_pnpm_isolated_state, read_yarn_berry_hoisted_graph,
    read_yarn_berry_hoisted_state, read_yarn_berry_isolated_graph, read_yarn_berry_isolated_state,
    read_yarn_classic_graph, read_yarn_classic_state,
};
use crate::state::{InstallGraph, InstallState};

use super::adapter::Adapter;

/// Package manager CLI binary name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentName {
    Npm,
    Pnpm,
    Yarn,
}

impl AgentName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
        }
    }
}

/// Specific package manager adapter kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    Npm,
    Pnpm,
    YarnClassic,
    YarnBerry,
}

impl AgentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::YarnClassic => "yarn-classic",
            Self::YarnBerry => "yarn-berry",
        }
    }
}

/// Layout of `node_modules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentLayout {
    Hoisted,
    Isolated,
}

/// Detected package manager metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub kind: AgentKind,
    pub name: AgentName,
    pub spec: String,
    pub version: String,
    pub executable: PathBuf,
    pub layout: AgentLayout,
}

/// Strategy used to read the install state for a detected agent and layout.
#[derive(Debug, Clone)]
pub enum StateReaderKind {
    Npm,
    PnpmHoisted,
    PnpmIsolated,
    YarnClassic,
    YarnBerryHoisted,
    YarnBerryIsolated { install_state_path: PathBuf },
}

/// Detected package manager for a project, together with its adapter and state reader.
#[derive(Debug, Clone)]
pub struct Agent {
    pub info: AgentInfo,
    pub adapter: &'static Adapter,
    pub root: PathBuf,
    pub reader: StateReaderKind,
}

impl Agent {
    /// Read the current install state of the project using the detected layout reader.
    pub async fn read_state(&self) -> Result<InstallState, ReaderError> {
        match &self.reader {
            StateReaderKind::Npm => read_npm_state(&self.root).await,
            StateReaderKind::PnpmHoisted => read_pnpm_hoisted_state(&self.root).await,
            StateReaderKind::PnpmIsolated => read_pnpm_isolated_state(&self.root).await,
            StateReaderKind::YarnClassic => read_yarn_classic_state(&self.root).await,
            StateReaderKind::YarnBerryHoisted => read_yarn_berry_hoisted_state(&self.root).await,
            StateReaderKind::YarnBerryIsolated { install_state_path } => {
                read_yarn_berry_isolated_state(&self.root, install_state_path).await
            }
        }
    }

    /// Read the current install state and parent-child dependency graph of the project
    /// using the detected layout reader.
    pub async fn read_graph(&self) -> Result<InstallGraph, ReaderError> {
        match &self.reader {
            StateReaderKind::Npm => read_npm_graph(&self.root).await,
            StateReaderKind::PnpmHoisted => read_pnpm_hoisted_graph(&self.root).await,
            StateReaderKind::PnpmIsolated => read_pnpm_isolated_graph(&self.root).await,
            StateReaderKind::YarnClassic => read_yarn_classic_graph(&self.root).await,
            StateReaderKind::YarnBerryHoisted => read_yarn_berry_hoisted_graph(&self.root).await,
            StateReaderKind::YarnBerryIsolated { install_state_path } => {
                read_yarn_berry_isolated_graph(&self.root, install_state_path).await
            }
        }
    }
}
