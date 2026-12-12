import signedEVRecord from "../fixtures/CTR-EV/signed-reading.json" with { type: "json" };
import { Chargy, IsAChargeTransparencyRecord, parseMetrologicalEnergyToKWh, SessionVerificationResult } from "@open-charging-cloud/chargy-core";
import type { IChargeTransparencyRecord, ISessionVerificationDimensions } from "@open-charging-cloud/chargy-core";

const result = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([]);
if (IsAChargeTransparencyRecord(result)) {
    const record: IChargeTransparencyRecord = result;
    throw new Error("Unexpected record " + record["@id"]);
}
if (!("status" in result) || result.status !== SessionVerificationResult.NoChargeTransparencyRecordsFound)
    throw new Error("Unexpected empty-input result");

const data = new TextEncoder().encode(JSON.stringify(signedEVRecord));
const evRecord = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([{ name: "ev.json", data }]);
if (!IsAChargeTransparencyRecord(evRecord) || evRecord.chargingSessions?.[0]?.evVerificationResult?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification.status !== "allValid")
    throw new Error("Expected a verified EV reading from the packed package");
const dimensions: ISessionVerificationDimensions | undefined = evRecord.chargingSessions?.[0]?.verificationResult?.dimensions;
if (dimensions?.ev !== "warning" || dimensions.keyTrust !== "not-evaluated")
    throw new Error("Expected independent session dimensions from the packed package");
if (!parseMetrologicalEnergyToKWh("1000 Wh")?.equals(1))
    throw new Error("Expected 1 kWh");
