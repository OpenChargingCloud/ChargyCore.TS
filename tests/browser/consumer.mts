import { Chargy, IsAChargeTransparencyRecord, SessionVerificationResult } from "@open-charging-cloud/chargy-core";
import type { IChargeTransparencyRecord } from "@open-charging-cloud/chargy-core";

const result = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([]);
if (IsAChargeTransparencyRecord(result)) {
    const record: IChargeTransparencyRecord = result;
    throw new Error("Unexpected record " + record["@id"]);
}
if (!("status" in result) || result.status !== SessionVerificationResult.NoChargeTransparencyRecordsFound)
    throw new Error("Unexpected empty-input result");
