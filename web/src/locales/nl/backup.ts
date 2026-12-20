import type { BackupKey } from "../backup.i18n";

export const backupStrings: Record<BackupKey, string> = {
  backupTitle: "Back-up en herstel",
  backupDesc: "Download de instellingendatabase, certificaten en geheimen als één archief, of herstel vanuit zo'n archief.",
  backupSecretsTitle: "De back-up bevat geheimen",
  backupSecretsWarn: "Hij bevat de privésleutels van certificaten en de sleutel waarmee geheimen in de database worden ontsleuteld. Behandel hem als een wachtwoord: bewaar hem versleuteld en met beperkte toegang.",
  backupPgNote: "Deze installatie gebruikt PostgreSQL: de back-up bevat alleen certificaten en geheimen. Maak een back-up van de database met pg_dump.",
  backupExcluded: "Niet inbegrepen: gegenereerde configuratieversies, verkeersgeschiedenis, verzoeklogs en de landendatabase (die worden opnieuw opgebouwd of opnieuw gedownload).",
  backupDownload: "Back-up downloaden",
  restoreTitle: "Herstellen vanuit een back-up",
  restoreHow: "Het geüploade archief wordt gecontroleerd en klaargezet. Bij de volgende herstart vervangt het de huidige instellingen, certificaten en geheimen; de huidige bestanden blijven bewaard in restore-backup-<time>/ in de gegevensmap.",
  restoreChoose: "Back-upbestand kiezen", restoreUpload: "Uploaden en controleren", restoreChecked: "Back-up gecontroleerd",
  restoreVersion: "Corvus-versie", restoreCreated: "Gemaakt", restoreEngine: "Database", restoreFiles: "Bestanden",
  restoreCerts: "Certificaten", restoreSecrets: "Geheimen",
  restoreNoDb: "Deze back-up bevat geen database (PostgreSQL): herstel de database met pg_restore.",
  restoreVersionDiffers: "De back-up is gemaakt met Corvus {v} (dit is {cur}). De database wordt bij het starten zo nodig gemigreerd.",
  restoreConfirm: "Herstellen bij volgende herstart",
  restoreConfirmWarn: "Alle huidige instellingen, certificaten en geheimen worden vervangen door de back-up. Wijzigingen die je tot de herstart maakt, gaan verloren.",
  restoreCancel: "Herstel annuleren", restoreStaged: "Herstel ingepland", restoreDiscarded: "Herstel geannuleerd",
  restorePending: "Herstel klaar — herstart de container om af te ronden",
  restorePendingDesc: "Voer dit uit in de map met docker-compose.yml. Tot die tijd draait Corvus door met de huidige configuratie.",
};
