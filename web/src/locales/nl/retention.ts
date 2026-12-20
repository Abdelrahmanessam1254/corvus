import type { RetentionKey } from "../retention.i18n";

export const retentionStrings: Record<RetentionKey, string> = {
  navRetention: "Gegevensbewaring",
  retentionDesc: "Bepaal hoelang en hoeveel verkeersstatistieken, beveiligingsgebeurtenissen en verzoeklogs worden bewaard. Gegevens boven de limieten worden elk uur automatisch opgeruimd.",
  retentionHow: "Statistieken en gebeurtenissen blijven bewaard na een herstart. Verzoeklogs worden per dag naar één bestand geschreven; eerdere dagen worden gecomprimeerd. Wordt de groottelimiet overschreden, dan worden de oudste dagbestanden eerst verwijderd.",
  logMode: "Verzoeklog",
  logModeOff: "Uit", logModeNotable: "Opvallende verzoeken", logModeAll: "Alle verzoeken",
  logModeDesc: "Opvallend: 4xx/5xx-antwoorden, blokkades, beveiligingsdetecties en wachttijden in de wachtrij. “Alle verzoeken” kan op drukke websites meerdere GB per dag worden.",
  logDays: "Logs bewaren (dagen)", logMaxMb: "Groottelimiet logs (MB)", logMaxHint: "Bij overschrijding worden de oudste dagbestanden eerst verwijderd.",
  statsDays: "Statistieken bewaren (dagen)", eventsDays: "Gebeurtenissen bewaren (dagen)",
  storageUsage: "Opslag", dbSize: "Database voor statistieken en gebeurtenissen", logSize: "Verzoeklogs", logFilesN: "{n} bestanden", logLimit: "max. {mb} MB",
  droppedLines: "{n} logregels weggegooid omdat de schijf het niet bijhield",
  archives: "Verzoeklogbestanden", noArchives: "Geen logbestanden", noArchivesDesc: "Met het verzoeklog ingeschakeld verschijnt hier één bestand per dag.",
  fileName: "Bestand", fileSize: "Grootte", fileModified: "Gewijzigd", retentionSaved: "Bewaarinstellingen opgeslagen",
  logModeAllHint: "“Alle verzoeken” komt overeen met de toegangslogs per host van Nginx Proxy Manager en is nodig voor bezoekersstatistieken (verkeersbronnen, UTM-campagnes).",
  referrer: "Herkomst (referrer)", combinedHint: "Downloaden in het nginx-formaat combined (voor loganalysetools zoals GoAccess)", combinedFormat: "Combined-formaat",
};
