/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import type { Chargy } from "./chargy";
import { assessImportLimit, stationDeltaEnergy, stationEnergyDirection, type EnergyIssue } from "./EnergyQuantities";
import { AlfenCrypt01 } from "./Alfen";
import { BSMCrypt01 } from "./BSMCrypt01";
import { ChargePointCrypt01 } from "./chargePoint";
import { EDL40Crypt01 } from "./EDL40";
import { EMHCrypt01, edlXMLSessionContext } from "./EMHCrypt01";
import { GDFCrypt01 } from "./GDFCrypt01";
import { MennekesCrypt01 } from "./Mennekes";
import { OCMFv1_x } from "./OCMFSessionVerification";
import { PCDFCrypt01 } from "./PCDF";
import * as chargyInterfaces from "./interfaces/chargyInterfaces";
import * as chargeTransparencyRecord from "./interfaces/IChargeTransparencyRecord";
import type * as publicKeyInfo from "./interfaces/IPublicKeyInfo";
import * as chargyLib from "./interfaces/chargyLib";
import type * as documentSignatures from "./DocumentSignatures";
import { verifySessionEVData } from "./EVMeasurementVerification";
import { chargePointSessionContext, ocmfSessionContext, outdatedSignatureAlgorithms, sessionVerificationDimensions, unfinishedISATransaction } from "./SessionVerification";
import { evaluateMeterKeyTrust, summarizeMeterKeyTrust } from "./MeterKeyTrust";
import { evidenceFailure, resolveEmbeddedProofs, type MeterKeyPolicy, type ProofIndex } from "./EmbeddedEvidence";
import { verifySessionDCCs } from "./DCCSessionVerification";
import type { IDCCTrustPolicy } from "./DCCTypes";
import type { VerifiedRecord, DetachedKeys } from "./CTRMerge";
import { indexRecord } from "./RecordIndex";

// A wire property cannot select the reported verifier. Record dispatch at
// the call site and retain only weak references to the verified session.
const dispatched = new WeakMap<chargeTransparencyRecord.IChargingSession, Set<string>>();

// These verifications span several files. A report names all that decide on the result.
const ocmfSources = [
    "src/OCMF.ts", "src/OCMFAlgorithms.ts", "src/OCMFDocuments.ts", "src/OCMFRecords.ts",
    "src/OCMFSessionVerification.ts", "src/OCMFSignatureValidation.ts"
];
const dccSources = [
    "src/DCCCalibration.ts", "src/DCCDocuments.ts", "src/DCCSessionVerification.ts", "src/DCCVerification.ts"
];

function track(session: chargeTransparencyRecord.IChargingSession, path: string): void {
    const paths = dispatched.get(session) ?? new Set<string>();
    paths.add(path);
    dispatched.set(session, paths);
}

export function verificationSources(session: chargeTransparencyRecord.IChargingSession): readonly string[] {
    return [...(dispatched.get(session) ?? [])];
}

// All records in an import share its policy snapshot and proof index. Each
// verify() call owns its own clone, meter lookup and session results.
export class RecordVerifier {
    constructor(private readonly chargy: Chargy,
                private readonly evPublicKeys: readonly documentSignatures.IDocumentPublicKey[] | undefined,
                private readonly customMeter: chargyInterfaces.GetMeterFunc | undefined,
                private readonly keyPolicy: MeterKeyPolicy | undefined,
                private readonly proofIndex: ProofIndex | undefined,
                private readonly dccTrust: IDCCTrustPolicy | undefined) {}

    public async verify(CTR: chargeTransparencyRecord.IChargeTransparencyRecord,
                        companions?: DetachedKeys): Promise<VerifiedRecord | chargyInterfaces.ISessionCryptoResult> {
        const { keyPolicy, proofIndex, dccTrust } = this;
        //#region Initial checks

        if (!chargeTransparencyRecord.IsAChargeTransparencyRecord(CTR))
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                message:   this.chargy.GetMultilanguageText("UnknownOrInvalidJSONChargeTransparencyFormat"),
                certainty: 0
            }

        //#endregion

        try
        {

            const record = chargeTransparencyRecord.CloneCTR(CTR);
            const index = indexRecord(record);
            if (index.conflictingMeterIds.size > 0)
            {
                record.errors ??= [];
                for (const meterId of index.conflictingMeterIds)
                {
                    record.errors.push(
                        chargyInterfaces.CreateError(
                            this.chargy.GetMultilanguageText(
                                `Conflicting public keys for energy meter '${meterId}' within the same charge transparency record!`
                            )
                        )
                    );
                }
            }
            const getMeter = this.customMeter ?? index.getMeter;
            if (record.chargingSessions)
            {
                for (const [sessionIndex, chargingSession] of record.chargingSessions.entries())
                {
                    const original = CTR.chargingSessions?.[sessionIndex];
                    chargyLib.setInternalReference(chargingSession, "ctr", record);
                    track(chargingSession, "src/RecordVerification.ts");
                    // Not every verifier states a result for the whole series,
                    // and the one the record brought along is not its own.
                    for (const measurement of chargingSession.measurements ?? [])
                        delete measurement.verificationResult;
                    const station = await this.processChargingSession(chargingSession, getMeter, companions?.detachedKeys);
                    if (companions?.ambiguous === true) {
                        station.errors ??= [];
                        station.errors.push(chargyInterfaces.CreateError(
                            this.chargy.GetMultilanguageText("Conflicting detached public keys"),
                            chargyInterfaces.ErrorLevel.high, "AMBIGUOUS_EXTERNAL_KEY"));
                    }
                    // On the session, not the record: the result of the check is the same.
                    for (const [code, details] of [
                        ["Verification_OutdatedCryptography",    outdatedSignatureAlgorithms(chargingSession).join(", ")],
                        ["Verification_TransactionNotCompleted", unfinishedISATransaction(chargingSession) ?? ""]
                    ] as const)
                        if (details !== "") {
                            station.warnings ??= [];
                            station.warnings.push(chargyInterfaces.CreateWarning(
                                this.chargy.GetMultilanguageText(code), chargyInterfaces.WarningLevel.medium, code, details));
                        }
                    const energyIssues = new Set<EnergyIssue>();
                    const energy = station.status === chargyInterfaces.SessionVerificationResult.ValidSignature
                        ? this.assessTotalEnergy(chargingSession, energyIssues)
                        : "not-evaluated";
                    if (energy === "implausible")
                        this.addChargeTransparencyRecordWarning(record, {
                            level:   this.getChargingSessionTotalEnergyWarningLevel(),
                            message: this.chargy.GetMultilanguageText("InplausibleTotalEnergyMeasurementWarning")
                        });

                    chargingSession.verificationResult = {
                        ...station,
                        ...(energyIssues.size ? { energyIssues: [...energyIssues] } : {}),
                        totalEnergyPlausibility: energy,
                        status: energy === "implausible"
                            ? chargyInterfaces.SessionVerificationResult.InplausibleMeasurement
                            : station.status
                    };

                    if (dccTrust !== undefined)
                        for (const path of dccSources) track(chargingSession, path);
                    const dccVerification = dccTrust !== undefined
                        ? await verifySessionDCCs(chargingSession, record, dccTrust, {
                              energyBalance: this.chargy.validationRules.chargingSession?.energyBalance
                          })
                        : undefined;

                    track(chargingSession, "src/EVMeasurementVerification.ts");
                    const evResult = verifySessionEVData(chargingSession, record, {
                        publicKeys: this.evPublicKeys,
                        energyBalance: this.chargy.validationRules.chargingSession?.energyBalance,
                        dccVerification
                    });
                    track(chargingSession, "src/SessionVerification.ts");
                    const dimensions = sessionVerificationDimensions(
                        chargingSession, station.status, energy, index.conflictingMeterIds, evResult
                    );
                    if (keyPolicy) {
                        const proofs = original ? proofIndex?.get(original) ?? [] : [];
                        if ("verifiers" in keyPolicy) track(chargingSession, "src/EmbeddedEvidence.ts");
                        const resolved = "verifiers" in keyPolicy
                            ? await resolveEmbeddedProofs(chargingSession, proofs, keyPolicy)
                            : { policy: keyPolicy, checks: undefined };
                        track(chargingSession, "src/MeterKeyTrust.ts");
                        const keyEvidence = await evaluateMeterKeyTrust(this.chargy, chargingSession, resolved.policy, dimensions.publicKey === "conflict");
                        chargingSession.verificationResult.dimensions = {
                            ...dimensions, keyTrust: evidenceFailure(resolved.checks ?? []) ?? summarizeMeterKeyTrust(keyEvidence), keyEvidence,
                            ...(resolved.checks === undefined ? {} : { proofChecks: resolved.checks })
                        };
                    }
                    else
                        chargingSession.verificationResult.dimensions = dimensions;
                    if (evResult !== undefined)
                        chargingSession.evVerificationResult = evResult;
                    else
                        delete chargingSession.evVerificationResult;

                    // Signatures above see the original EV fields. Drop stored results
                    // for which this verifier publishes no fresh inline result.
                    for (const series of chargingSession.evMeasurements ?? []) {
                        delete series.verificationResult;
                        for (const value of series.values)
                            delete value.result;
                    }
                    for (const series of chargingSession.clockComparisons ?? []) {
                        for (const sample of series.values)
                            delete sample.result;
                    }
                    for (const confirmation of chargingSession.evConfirmations ?? [])
                        delete confirmation.verificationResult;
                }
            }
            return { record, index, original: CTR };
        }
        catch (exception)
        {
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                message:   this.chargy.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                certainty:  0
            }
        }

    }

    //#region (private) assessTotalEnergy(chargingSession)

    private assessTotalEnergy(chargingSession: chargeTransparencyRecord.IChargingSession,
                              issues: Set<EnergyIssue>): chargyInterfaces.TotalEnergyPlausibility
    {

        let evaluated = false;
        let incomplete = false;
        for (const measurement of chargingSession.measurements ?? [])
        {
            track(chargingSession, "src/EnergyQuantities.ts");
            if (stationEnergyDirection(measurement) !== "charge")
                continue;

            const result = stationDeltaEnergy(chargingSession, measurement);
            if (result.joules === null) {
                issues.add(result.issue);
                incomplete = true;
                continue;
            }

            // A decreasing import counter is implausible even without an upper limit.
            const assessment = assessImportLimit(result.joules, this.chargy.validationRules.chargingSession?.totalEnergy?.rule);
            if (assessment.result === "implausible") return "implausible";
            if (assessment.result === "not-evaluated") {
                issues.add("ENERGY_RULE_UNAVAILABLE");
                incomplete = true;
            }
            evaluated = true;
        }

        return evaluated && !incomplete ? "plausible" : "not-evaluated";

    }

    private getChargingSessionTotalEnergyWarningLevel(): chargyInterfaces.WarningLevel
    {

        return this.chargy.validationRules.chargingSession?.totalEnergy?.level ??
               chargyInterfaces.WarningLevel.low;

    }

    private addChargeTransparencyRecordWarning(CTR:     chargeTransparencyRecord.IChargeTransparencyRecord | undefined,
                                               warning: chargyInterfaces.IWarning): void
    {

        if (CTR == null)
            return;

        CTR.warnings ??= [];

        if (!CTR.warnings.some(existingWarning => this.isSameWarning(existingWarning, warning)))
            CTR.warnings.push(warning);

    }

    private isSameWarning(left:  chargyInterfaces.IWarning,
                          right: chargyInterfaces.IWarning): boolean
    {

        return left.level   === right.level &&
               left.message === right.message;

    }

    //#endregion

    //#region (private) processChargingSession(chargingSession)

    private async processChargingSession(chargingSession: chargeTransparencyRecord.IChargingSession,
                                         getMeter: chargyInterfaces.GetMeterFunc,
                                         detachedKeys?: publicKeyInfo.IPublicKey[]): Promise<chargyInterfaces.ISessionCryptoResult>
    {

        //ToDo: Verify @id exists
        //ToDo: Verify @context
        //ToDo: Verify begin & end
        //ToDo: Verify chargingStationOperatorId  => set chargingStationOperator
        //ToDo: Verify chargingPoolId             => set chargingPool
        //ToDo: Verify chargingStationId          => set chargingStation
        //ToDo: Verify EVSEId                     => set EVSE
        //ToDo: Verify meterId                    => set meter
        //ToDo: Verify tariffId                   => set tariff
        //ToDo: Verify measurements exists & count >= 1

        let verificationResult: chargyInterfaces.ISessionCryptoResult;

        switch (chargingSession["@context"])
        {

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/GDFCrypt01+json":
                {
                    track(chargingSession, "src/GDFCrypt01.ts");
                    const method = new GDFCrypt01(this.chargy, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case edlXMLSessionContext:
            case "https://open.charging.cloud/contexts/SessionSignatureFormats/EMHCrypt01+json":
                {
                    track(chargingSession, "src/EMHCrypt01.ts");
                    const method = new EMHCrypt01(this.chargy, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case ocmfSessionContext:
                {
                    for (const path of ocmfSources) track(chargingSession, path);
                    const method = new OCMFv1_x(this.chargy);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case chargePointSessionContext:
                {
                    track(chargingSession, "src/chargePoint.ts");
                    const method = new ChargePointCrypt01(this.chargy);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession, detachedKeys);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/AlfenCrypt01+json":
                {
                    track(chargingSession, "src/Alfen.ts");
                    const method = new AlfenCrypt01(this.chargy, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/MennekesCrypt01+json":
                {
                    track(chargingSession, "src/Mennekes.ts");
                    const method = new MennekesCrypt01(this.chargy, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/PCDF+json":
                {
                    track(chargingSession, "src/PCDF.ts");
                    const method = new PCDFCrypt01(this.chargy);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/EDL40+json":
                {
                    track(chargingSession, "src/EDL40.ts");
                    const method = new EDL40Crypt01(this.chargy);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/bsm-ws36a-v0+json":
                {
                    track(chargingSession, "src/BSMCrypt01.ts");
                    const method = new BSMCrypt01(this.chargy, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            default:
                verificationResult = {
                    status:    chargyInterfaces.SessionVerificationResult.UnknownSessionFormat,
                    message:   this.chargy.GetMultilanguageText("UnknownOrInvalidChargingSessionFormat"),
                    certainty: 0
                }
                break;

        }

        return verificationResult;

    }

    //#endregion
}
