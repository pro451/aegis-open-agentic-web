// Harbor Library actions (fictional demo peer): read-only public facts.
import { LIBRARY, searchCatalogue } from "./library-data.js";

export function libraryActionDefinitions({ bridge = false } = {}) {
  const shared = bridge ? { availability: "bridge", callerOrigins: ["*"] } : {};
  return [
    { name: "get_opening_hours", effect: "read", ...shared,
      description: "Read Harbor Library opening hours. Call this when the visitor asks when the library or reading room opens or closes.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async () => ({ ok: true, openingHours: LIBRARY.openingHours }) },
    { name: "search_catalogue", effect: "read", ...shared,
      description: "Search the Harbor Library catalogue by title or author keyword. Call this when the visitor asks whether a book is held or available.",
      inputSchema: { type: "object", additionalProperties: false, required: ["query"],
        properties: { query: { type: "string", minLength: 1, maxLength: 80, description: "Title or author keyword." } } },
      execute: async ({ query }) => ({ ok: true, results: searchCatalogue(query) }) },
    { name: "check_desk_availability", effect: "read", ...shared,
      description: "Read how many study desks are free at Harbor Library. Call this when the visitor asks about desk or reading-room availability.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: async () => ({ ok: true, desks: LIBRARY.desks }) },
  ];
}
export const registerActions = (actions) => {
  for (const def of libraryActionDefinitions()) actions.register(def);
};
