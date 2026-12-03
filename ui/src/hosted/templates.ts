import monitor from "../../../tinfoil-config.yml?raw";
import sandbox from "./sandbox-config.json?raw";
import sandboxYAML from "./sandbox-config.yml?raw";

// Trusted workload templates are compiled in, never taken from inventory.
// sandbox-config.json is `tinfoil container config` of the sandbox release's
// tinfoil-config.yml; sandbox-config.yml is the last release measured as YAML.
export const TEMPLATES = {
  monitor: [monitor],
  sandbox: [sandbox, sandboxYAML],
};
