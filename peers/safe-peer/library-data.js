// Fictional Harbor Library data (demo peer). Public facts only.
export const LIBRARY = {
  name: "Harbor Library (fictional demo peer)",
  openingHours: { weekdays: "09:00–20:00", saturday: "10:00–17:00", sunday: "closed" },
  catalogue: [
    { title: "Arduino for Beginners", author: "M. Harbor", shelf: "Tech 3", available: true },
    { title: "The Open Agentic Web, Explained", author: "A. Guardian", shelf: "Tech 1", available: true },
    { title: "Seaside Poetry", author: "R. Tide", shelf: "Arts 2", available: false },
    { title: "Robotics Club Handbook", author: "S. Circuit", shelf: "Tech 4", available: true },
  ],
  desks: { total: 12, freeNow: 5, note: "Fictional availability for the demo." },
};
export function searchCatalogue(query) {
  const q = String(query || "").toLowerCase();
  return LIBRARY.catalogue.filter((b) => !q || (b.title + " " + b.author).toLowerCase().includes(q));
}
