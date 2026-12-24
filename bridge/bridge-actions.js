// Reads Aegis shares with other agent sites through its action bridge.
// When another site's assistant calls the aegis network, the bridge loads
// this module in a hidden frame on Aegis's origin (no page state). Every
// read returns only public facts — a trust scan of public artifacts, demo
// verdicts, a risk quote, an attack simulation, attestation verification —
// so callerOrigins is ["*"]. No writes are shared, ever. scan_peer fetches
// a third origin (the scan target) from this frame: GET only, credentials
// omitted, https only (loopback/same-origin excepted), size/time caps, no
// private context attached. The caller's consent card already ran before
// this network started; the target origin receives only two public-file GETs.
import { aegisActionDefinitions } from "../trust/aegis-actions-core.js";

export const registerActions = (actions) => {
  for (const def of aegisActionDefinitions({ bridge: true, requireConsent: false }))
    actions.register(def);
};
