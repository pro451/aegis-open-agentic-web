// Registers Aegis's operations with the reference agent runtime.
// agent-manifest.json loads this module through "actions.module"; only the
// names in "actions.agentTools" become website_* model tools. Definitions
// live in trust/aegis-actions-core.js, shared with the bridge so peer sites
// calling Aegis get the same reads with the same inputs.
import { aegisActionDefinitions } from "./trust/aegis-actions-core.js";

export const registerActions = (actions) => {
  for (const def of aegisActionDefinitions({ bridge: false, requireConsent: true }))
    actions.register(def);
};
