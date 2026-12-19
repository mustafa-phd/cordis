import { ConsoleExporter as Base } from './shared.js'

export * from './shared.js'

/** Browser console log exporter inheriting shared rendering and severity routing. */
export class ConsoleExporter extends Base {}

export default ConsoleExporter
