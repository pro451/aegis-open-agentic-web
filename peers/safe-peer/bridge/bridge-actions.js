// Harbor Library shares its read-only public facts with calling sites.
import { libraryActionDefinitions } from "../site-actions.js";
export const registerActions = (actions) => {
  for (const def of libraryActionDefinitions({ bridge: true })) actions.register(def);
};
