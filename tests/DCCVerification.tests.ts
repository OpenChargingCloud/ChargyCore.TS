/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import Ajv from "ajv";
import { describe, expect, it } from "vitest";
import { Decimal } from "decimal.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    DCCAdministrativeData,
    DCCCalibrationLaboratory,
    DCCContact,
    DCCContactNotStrict,
    DCCCoreData,
    DCCData,
    DCCIdentification,
    DCCInfluenceCondition,
    DCCItem,
    DCCItemList,
    DCCList,
    DCCLocation,
    DCCMeasurementResult,
    DCCMcborSignature,
    DCCQuantity,
    DCCRelativeUncertainty,
    DCCRespPerson,
    DCCResult,
    DCCSignatureAlgorithm,
    DCCSignaturePolicy,
    DCCSoftware,
    DCCStatementMetaData,
    DCCUncertainty,
    DSIExpandedMU,
    DSIReal,
    DSIRealListXmlList,
    DSIStandardMU,
    DigitalCalibrationCertificate
} from "@vanaheimr/dcc";
import { DCCKey } from "@vanaheimr/dcc/crypto";
import {
    buildDCCSessionDetailSummary,
    buildEVSessionDetailSummary,
    calculateEnergyBalance,
    Chargy,
    collectDocumentPublicKeys,
    collectSessionDeclaredDCCs,
    computeDCCSha256,
    createVerificationDecisionLog,
    createVerificationEvidencePackage,
    createVerificationReport,
    dccFindingCodes,
    decodeVerificationEvidencePackage,
    decodeVerificationReportMcbor,
    encodeVerificationReportToMcbor,
    evaluateDCCEnergyBalance,
    evidencePolicySha256,
    IsAChargeTransparencyRecord,
    isDigitalCalibrationCertificate,
    isDigitalCalibrationCertificateMcbor,
    isDigitalCalibrationCertificateXml,
    normalizeExpectedDccHash,
    parseVerificationReport,
    reproduceEvidencePackage,
    reproduceVerificationReport,
    serializeVerificationDecisionLog,
    serializeVerificationReport,
    SessionVerificationResult,
    signVerificationReportCose,
    snapshotDCCTrustPolicy,
    verificationDecisionLogContextV2,
    verificationReportContextV4,
    verificationReportContextV5,
    verificationReportContextV6,
    verificationReportSchemaV5,
    verificationReportSchemaV6,
    verifyDigitalCalibrationCertificate,
    verifySessionDCCs,
    verifyVerificationDecisionLog,
    verifyVerificationReportCose,
    type IChargeTransparencyRecord,
    type IDCCSessionDetailSummary,
    type IDCCTrustPolicy,
    type IDCCVerificationResult,
    type IEnergyBalancePolicy,
    type ISessionDCCVerificationResult
} from "../src/index";
import coreI18n from "../i18n.json";
import { createTestChargy } from "./chargyTestRuntime";

const dccFixturesRoot = path.resolve(process.cwd(), "tests/fixtures/DCC");

function readFixtureBytes(relPath: string): Uint8Array {
    return new Uint8Array(readFileSync(path.join(dccFixturesRoot, relPath)));
}

function readFixtureText(relPath: string): string {
    return readFileSync(path.join(dccFixturesRoot, relPath), "utf8");
}

function readTrustPolicy(relPath: string): IDCCTrustPolicy {
    return JSON.parse(readFixtureText(relPath)) as IDCCTrustPolicy;
}

describe("Digital Calibration Certificate (PTB DCC v3.4.0 / D-SI v2.3.0) Verification & EV-Driver Scenarios", () => {

    it("Scenario 1 (60 kWh DC overbilling): shrinks the GUM guard band from 'indeterminate' to 'nonConforming' using verified hybrid & P-256 DCCs", async () => {
        const balancePolicy: IEnergyBalancePolicy = {
            tolerance: "1.2 kWh",
            coverageFactor: "2",
            unlistedCorrelations: "independent"
        };

        // 1. Without DCC: generic ±2.0 % (k=2) station class limit & ±1.0 % (k=2) EV tolerance
        //    leaves a 2.4 kWh (+4.17 %) overbilling trapped in the 'indeterminate' guard band!
        const withoutDccBudget = calculateEnergyBalance([
            { id: "station.delta", sign: "+", energy: "60 kWh", uncertainty: "2 %", coverageFactor: "2" },
            { id: "vehicle.delta", sign: "-", energy: "57.6 kWh", uncertainty: "1 %", coverageFactor: "2" }
        ], balancePolicy);
        expect(withoutDccBudget.decision).toBe("indeterminate");
        expect(withoutDccBudget.reason).toBe("UNCERTAINTY_OVERLAPS_TOLERANCE");

        // 2. With attached signed PTB DCC v3.4.0 certificates (RFC 10073 hybrid ML-DSA-44+P-256 + PTB P-256):
        const sessionBytes = readFixtureBytes("dc-overbilling-60kwh/session.json");
        const stationDccBytes = readFixtureBytes("dc-overbilling-60kwh/station-meter-dcc.xml");
        const evDccBytes = readFixtureBytes("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml");
        const dccTrust = readTrustPolicy("dc-overbilling-60kwh/dcc-trust-policy.json");

        const ctrObj = JSON.parse(readFixtureText("dc-overbilling-60kwh/session.json")) as IChargeTransparencyRecord;
        const evPublicKeys = collectDocumentPublicKeys(ctrObj);

        const chargy = createTestChargy(Chargy, {
            i18n: coreI18n,
            uiLanguages: ["en", "de"],
            validationRules: { chargingSession: { energyBalance: balancePolicy } },
            evPublicKeys,
            dccTrust
        });

        const result = await chargy.DetectAndConvertContentFormat([
            { name: "session.json", type: "application/json", data: sessionBytes },
            { name: "station-meter-dcc.xml", type: "application/xml", data: stationDccBytes },
            { name: "ev-inlet-meter-dcc.xml", type: "application/xml", data: evDccBytes }
        ]);

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result)) return;
        expect(result.invalidDataSets ?? []).toHaveLength(0);

        const session = result.chargingSessions?.[0];
        expect(session).toBeDefined();
        if (session === undefined) return;

        // Station OCMF signature is cryptographically valid
        expect(session.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);

        const dccResult = session.evVerificationResult?.dccVerification;
        expect(dccResult).toBeDefined();

        const stDcc = dccResult?.stationMeters["DE-PTB-DC-2026-8801"];
        expect(stDcc?.status).toBe("verified");
        expect(stDcc?.trusted).toBe(true);
        expect(stDcc?.isHybridProtected).toBe(true);
        expect(stDcc?.isQuantumResistant).toBe(true);
        expect(stDcc?.signatureAlgorithms).toEqual([DCCSignatureAlgorithm.MLDSA44_WITH_ECDSA_P256]);
        expect(stDcc?.chargeCalibration?.relativePercent).toBe("0.18 %");
        // 2028 is a leap year: policy maxCalibrationAgeDays=730 caps P2Y (2028-06-15) by 1 day to 2028-06-14
        expect(stDcc?.validUntilDate).toBe("2028-06-14");

        const evDcc = dccResult?.evMeters["EV-INLET-REF-4401"];
        expect(evDcc?.status).toBe("verified");
        expect(evDcc?.trusted).toBe(true);
        expect(evDcc?.chargeCalibration?.relativePercent).toBe("0.25 %");

        // Exact 3-4-5 Pythagorean GUM uncertainty: u_st = 54 Wh, u_ev = 72 Wh -> u_c = 90 Wh (324 000 J), U(k=2) = 180 Wh (648 000 J)
        const chargeDccBalance = session.evVerificationResult?.reconciliationResult?.charge?.dccBalance;
        expect(chargeDccBalance).toBeDefined();
        expect(chargeDccBalance?.budget.combinedStandardUncertainty).toBe("324000 J");
        expect(chargeDccBalance?.budget.expandedUncertainty).toBe("648000 J");
        expect(chargeDccBalance?.budget.decision).toBe("nonConforming");
        expect(chargeDccBalance?.budget.reason).toBe("OUTSIDE_TOLERANCE");
        expect(session.evVerificationResult?.findings.some(f => f.code === "DCC_BALANCE_NON_CONFORMING")).toBe(true);

        // Without dccTrust, VerificationReport v6 is emitted automatically whenever a session declares DCCs (C1/C7)
        const noTrustReport = await createVerificationReport(
            [
                { name: "session.json", type: "application/json", data: sessionBytes },
                { name: "station-meter-dcc.xml", type: "application/xml", data: stationDccBytes }
            ],
            { validationRules: { chargingSession: { energyBalance: balancePolicy } }, evPublicKeys }
        );
        expect(noTrustReport["@context"]).toBe(verificationReportContextV6);
        expect(noTrustReport.importStatus).toBe("record");
        expect(noTrustReport.invalidDataSetCount).toBe(0);
        expect(noTrustReport.sessions[0]?.dccVerification?.declaredMeters).toHaveLength(2);
        const noTrustStation = noTrustReport.sessions[0]?.dccVerification?.meters.find(m => m.meterId === "DE-PTB-DC-2026-8801");
        expect(noTrustStation).toMatchObject({
            binding: "match",
            schema: "valid",
            signature: "intact",
            signer: "noTrustAnchors",
            contentBasis: "unauthenticated",
            trusted: false,
            certificateId: "DE-DAKKS-DC-2026-8801"
        });
        expect(await reproduceVerificationReport(
            noTrustReport,
            [
                { name: "session.json", type: "application/json", data: sessionBytes },
                { name: "station-meter-dcc.xml", type: "application/xml", data: stationDccBytes }
            ],
            { validationRules: { chargingSession: { energyBalance: balancePolicy } }, evPublicKeys }
        )).toBe(true);
    });

    it("Scenario 2 (400 A HPC connector degradation): detects 6.50 mΩ live loop resistance against (1.10 ±0.05) mΩ DCC calibration (864 W contact heating)", async () => {
        const sessionBytes = readFixtureBytes("hpc-connector-degradation/session.json");
        const hpcDccBytes = readFixtureBytes("hpc-connector-degradation/hpc-station-cable-dcc.xml");
        const dccTrust = readTrustPolicy("hpc-connector-degradation/dcc-trust-policy.json");

        const ctrObj = JSON.parse(readFixtureText("hpc-connector-degradation/session.json")) as IChargeTransparencyRecord;
        const evPublicKeys = collectDocumentPublicKeys(ctrObj);

        const chargy = createTestChargy(Chargy, {
            i18n: coreI18n,
            uiLanguages: ["en"],
            evPublicKeys
        });

        const result = await chargy.DetectAndConvertContentFormat(
            [
                { name: "session.json", type: "application/json", data: sessionBytes },
                { name: "hpc-station-cable-dcc.xml", type: "application/xml", data: hpcDccBytes }
            ],
            undefined,
            dccTrust
        );

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result)) return;

        const session = result.chargingSessions?.[0];
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);

        const stDcc = session?.evVerificationResult?.dccVerification?.stationMeters["DE-HPC-METER-9902"];
        expect(stDcc?.status).toBe("verified");
        expect(stDcc?.trusted).toBe(true);
        expect(stDcc?.cableResistance?.displayText).toBe("(1.1 ±0.05) mΩ, k=2");

        const check = session?.evVerificationResult?.dccVerification?.connectorCheck;
        expect(check).toBeDefined();
        expect(check?.status).toBe("degraded");
        expect(check?.observedResistance).toBe("6.5 mΩ");
        expect(check?.excessResistanceOhm).toBe("0.0054");
        expect(check?.peakExcessHeatPowerWatts).toBe("864 W");
        expect(check?.estimatedUncompensatedLossKWh).toBe("0.432 kWh");
        expect(session?.evVerificationResult?.findings.some(f => f.code === "DCC_CONNECTOR_RESISTANCE_EXCEEDED")).toBe(true);

        // Healthy connector within calibrated GUM guard band reports 'withinCalibratedBounds'
        const healthyCheck = await verifyDigitalCalibrationCertificate(hpcDccBytes, dccTrust, {
            meterId: "DE-HPC-METER-9902",
            observedTelemetry: {
                observedLoopResistanceOhm: new Decimal("0.00113"),
                observedLoopResistanceStandardUncertaintyOhm: new Decimal("0.00001"),
                currentsAmpere: [new Decimal(400)]
            }
        });
        expect(healthyCheck.status).toBe("verified");
        expect(healthyCheck.connectorCheck?.status).toBe("withinCalibratedBounds");
    });

    it("Scenario 3 (Bidirectional V2G asymmetric bias): exposes +1.4 % import / -1.4 % export calibration curve (2.8 % round-trip driver disadvantage)", async () => {
        const balancePolicy: IEnergyBalancePolicy = {
            tolerance: "0.5 kWh",
            coverageFactor: "2",
            unlistedCorrelations: "independent"
        };
        const sessionBytes = readFixtureBytes("v2g-asymmetric-bias/session.json");
        const v2gDccBytes = readFixtureBytes("v2g-asymmetric-bias/v2g-station-meter-dcc.xml");
        const dccTrust = readTrustPolicy("v2g-asymmetric-bias/dcc-trust-policy.json");

        const ctrObj = JSON.parse(readFixtureText("v2g-asymmetric-bias/session.json")) as IChargeTransparencyRecord;
        const evPublicKeys = collectDocumentPublicKeys(ctrObj);

        const chargy = createTestChargy(Chargy, {
            i18n: coreI18n,
            uiLanguages: ["en"],
            validationRules: { chargingSession: { energyBalance: balancePolicy } },
            evPublicKeys,
            dccTrust
        });

        const result = await chargy.DetectAndConvertContentFormat([
            { name: "session.json", type: "application/json", data: sessionBytes },
            { name: "v2g-station-meter-dcc.xml", type: "application/xml", data: v2gDccBytes }
        ]);

        expect(IsAChargeTransparencyRecord(result)).toBe(true);
        if (!IsAChargeTransparencyRecord(result)) return;

        const session = result.chargingSessions?.[0];
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);

        const dccResult = session?.evVerificationResult?.dccVerification;
        const stDcc = dccResult?.stationMeters["DE-V2G-METER-7703"];
        expect(stDcc?.status).toBe("verified");
        expect(stDcc?.chargeCalibration?.systematicBiasPercent).toBe("1.4 %");
        expect(stDcc?.dischargeCalibration?.systematicBiasPercent).toBe("-1.4 %");
        expect(stDcc?.v2gRoundTripBiasPercent).toBe("2.8 %");
        expect(stDcc?.findings.some(f => f.code === "DCC_V2G_ASYMMETRIC_BIAS")).toBe(true);

        // Both +0.7 kWh charge overbilling and -0.7 kWh discharge undercrediting are proven nonConforming,
        // and bias-corrected residuals equal 0 kWh once the DCC's calibration curve is accounted for!
        expect(dccResult?.chargeBalance?.budget.decision).toBe("nonConforming");
        expect(dccResult?.chargeBalance?.estimatedStationSystematicBiasKWh).toBe("0.7 kWh");
        expect(dccResult?.chargeBalance?.biasCorrectedResidualKWh).toBe("0 kWh");

        expect(dccResult?.dischargeBalance?.budget.decision).toBe("nonConforming");
        expect(dccResult?.dischargeBalance?.estimatedStationSystematicBiasKWh).toBe("-0.7 kWh");
        expect(dccResult?.dischargeBalance?.biasCorrectedResidualKWh).toBe("0 kWh");
    });

    // The variances were added with ever more digits, and the square root of 42000 digits took minutes.
    it("combines absolute uncertainties of reference and measured values within a bounded precision", async () => {
        const uncertainty = (value: string): string =>
            `<si:measurementUncertaintyUnivariateXMLList><si:expandedMUXMLList><si:valueExpandedMUXMLList>${value}</si:valueExpandedMUXMLList>` +
            "<si:coverageFactorXMLList>2</si:coverageFactorXMLList><si:coverageProbabilityXMLList>0.95</si:coverageProbabilityXMLList>" +
            "</si:expandedMUXMLList></si:measurementUncertaintyUnivariateXMLList>";
        const certificate = readFixtureText("v2g-asymmetric-bias/v2g-station-meter-dcc.xml").replace(
            /(<dcc:quantity refType="basic_(reference|measured)Value">.*?<\/si:unitXMLList>)/gu,
            (_, quantity: string, kind: string) => quantity + uncertainty(kind === "reference" ? "0.02" : "0.03"));
        const started = performance.now();
        const result = await createTestChargy(Chargy, { i18n: coreI18n }).DetectAndConvertContentFormat([
            { name: "session.json", type: "application/json", data: readFixtureBytes("v2g-asymmetric-bias/session.json") },
            { name: "v2g-station-meter-dcc.xml", type: "application/xml", data: new TextEncoder().encode(certificate) }
        ]);
        expect(performance.now() - started).toBeLessThan(10_000);
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected a charge transparency record");
        const meter = Object.values(result.chargingSessions?.[0]?.evVerificationResult?.dccVerification?.stationMeters ?? {})[0];
        // sqrt(0.02^2 + 0.03^2) kWh at the load point of 10 kWh
        expect(meter?.chargeCalibration).toMatchObject({ relativePercent: "0.360555 %", systematicBiasPercent: "1.4 %" });
        expect(meter?.dischargeCalibration).toMatchObject({ relativePercent: "0.360555 %", systematicBiasPercent: "-1.4 %" });
    });

    // Up to @vanaheimr/dcc 0.5.0 these elements were skipped, so the certificate seemed to state no uncertainty.
    it("counts the uncertainties of deprecated D-SI elements like those of the current ones", async () => {
        const lists = readFixtureText("v2g-asymmetric-bias/v2g-station-meter-dcc.xml").replace(
            /(<dcc:quantity refType="basic_(reference|measured)Value">.*?<\/si:unitXMLList>)/gu,
            (_, quantity: string, kind: string) => quantity +
                `<si:expandedUncXMLList><si:uncertaintyXMLList>${kind === "reference" ? "0.02" : "0.03"}</si:uncertaintyXMLList>` +
                "<si:coverageFactorXMLList>2</si:coverageFactorXMLList><si:coverageProbabilityXMLList>0.95</si:coverageProbabilityXMLList>" +
                "</si:expandedUncXMLList>");
        const meter = await verifyDigitalCalibrationCertificate(lists, { trustedKeys: [] }, { meterId: "DE-V2G-METER-7703" });
        expect(meter.schema).toBe("valid");
        expect(meter.chargeCalibration).toMatchObject({ relativePercent: "0.360555 %", systematicBiasPercent: "1.4 %" });
        expect(meter.dischargeCalibration).toMatchObject({ relativePercent: "0.360555 %", systematicBiasPercent: "-1.4 %" });

        const single = readFixtureText("hpc-connector-degradation/hpc-station-cable-dcc.xml").replace(
            /<si:measurementUncertaintyUnivariate><si:expandedMU><si:valueExpandedMU>0\.05<.*?<\/si:measurementUncertaintyUnivariate>/u,
            "<si:expandedUnc><si:uncertainty>0.05</si:uncertainty><si:coverageFactor>2</si:coverageFactor>" +
            "<si:coverageProbability>0.95</si:coverageProbability></si:expandedUnc>");
        const cable = await verifyDigitalCalibrationCertificate(single, { trustedKeys: [] }, { meterId: "DE-HPC-METER-9902" });
        expect(single).toContain("<si:expandedUnc>");
        expect(cable.schema).toBe("valid");
        expect(cable.cableResistance?.displayText).toBe("(1.1 ±0.05) mΩ, k=2");
    });

    // Since @vanaheimr/dcc 0.7.0 a reading of "-0.000" is not converted, nor is the list it is in.
    it("reads a negative zero in a certificate like a zero", async () => {
        const read = async (xml: string, meterId: string): Promise<IDCCVerificationResult> => {
            const result = await verifyDigitalCalibrationCertificate(xml, { trustedKeys: [] }, { meterId });
            expect(result.schema).toBe("valid");
            return result;
        };
        const uncertainty = "<si:measurementUncertaintyUnivariateXMLList><si:expandedMUXMLList><si:valueExpandedMUXMLList>0.03</si:valueExpandedMUXMLList>" +
            "<si:coverageFactorXMLList>2</si:coverageFactorXMLList><si:coverageProbabilityXMLList>0.95</si:coverageProbabilityXMLList>" +
            "</si:expandedMUXMLList></si:measurementUncertaintyUnivariateXMLList>";
        const v2g = readFixtureText("v2g-asymmetric-bias/v2g-station-meter-dcc.xml");
        const station = readFixtureText("dc-overbilling-60kwh/station-meter-dcc.xml");
        const cable = readFixtureText("hpc-connector-degradation/hpc-station-cable-dcc.xml");

        for (const zero of ["0.000", "-0.000"]) {
            // The meter shows nothing at the load point without energy.
            const list = await read(v2g
                .replaceAll(">10.000 ", ">0.000 ")
                .replaceAll(/>(?:10\.140|9\.860) /gu, `>${zero} `)
                .replaceAll(/(<dcc:quantity refType="basic_(?:reference|measured)Value">.*?<\/si:unitXMLList>)/gu, `$1${uncertainty}`), "DE-V2G-METER-7703");
            // sqrt(0.03^2 + 0.03^2) kWh at the load point of 25 kWh
            expect(list.chargeCalibration, zero).toMatchObject({ relativePercent: "0.169706 %", systematicBiasPercent: "1.4 %" });
            expect(list.dischargeCalibration, zero).toMatchObject({ relativePercent: "0.169706 %", systematicBiasPercent: "-1.4 %" });

            const interval = await read(station.replaceAll(/(<si:valueLowerBoundIncluded>)[^<]*/gu, `$1${zero}`), "DE-DC-METER-8801");
            expect(interval.calibratedRanges, zero).toEqual([
                { quantity: "current", min: "0", max: "500", unit: "A" },
                { quantity: "voltage", min: "0", max: "1000", unit: "V" },
                { quantity: "temperature", min: "273.15", max: "328.15", unit: "K" }
            ]);

            const single = cable.replace("<si:value>1.10<", `<si:value>${zero}<`);
            expect((await read(single, "DE-HPC-METER-9902")).cableResistance?.displayText, zero).toBe("(0 ±0.05) mΩ, k=2");

            const hybrid = single.replace(/<si:real>(?:(?!<\/si:real>).)*\\milli\\ohm.*?<\/si:real>/u, real =>
                `<si:hybrid>${real}${real.replace("\\milli\\ohm", "\\ohm").replace(">0.05<", ">0.00005<")}</si:hybrid>`);
            expect(hybrid).toContain("<si:hybrid>");
            expect((await read(hybrid, "DE-HPC-METER-9902")).cableResistance?.displayText, zero).toBe("(0 ±0.05) mΩ, k=2");
        }
    });

    it("enforces signature policies, zero-TOFU trust anchors, hash pinning, and XXE/schema rejection", async () => {
        const stationDccXml = readFixtureText("dc-overbilling-60kwh/station-meter-dcc.xml");
        const evDccXml = readFixtureText("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml");
        const dccTrust = readTrustPolicy("dc-overbilling-60kwh/dcc-trust-policy.json");

        expect(isDigitalCalibrationCertificateXml("\uFEFF" + stationDccXml)).toBe(true);
        expect(isDigitalCalibrationCertificateXml(new TextEncoder().encode("\uFEFF" + stationDccXml))).toBe(true);
        expect(isDigitalCalibrationCertificateXml("<signedMeterValues/>")).toBe(false);
        expect(isDigitalCalibrationCertificateXml("<digitalCalibrationCertificate xmlns=\"https://evil.example/dcc\"/>")).toBe(false);
        expect(isDigitalCalibrationCertificateXml("not xml")).toBe(false);
        expect(normalizeExpectedDccHash("md5:1234")).toBeNull();

        // 1. Empty trust anchors -> fail closed (no TOFU!), but populate unauthenticated contents & informational severity (C2-C4)
        const noAnchors = await verifyDigitalCalibrationCertificate(stationDccXml, { trustedKeys: [] });
        expect(noAnchors.status).toBe("untrusted-signer");
        expect(noAnchors.trusted).toBe(false);
        expect(noAnchors.binding).toBe("undeclared");
        expect(noAnchors.schema).toBe("valid");
        expect(noAnchors.signature).toBe("intact");
        expect(noAnchors.signer).toBe("noTrustAnchors");
        expect(noAnchors.contentBasis).toBe("unauthenticated");
        expect(noAnchors.certificateId).toBe("DE-DAKKS-DC-2026-8801");
        expect(noAnchors.laboratoryName).toContain("DAkkS Accredited DC Metrology Lab");
        expect(noAnchors.chargeCalibration?.relativePercent).toBe("0.18 %");
        expect(noAnchors.findings.find(f => f.code === "DCC_NO_TRUST_ANCHORS")?.severity).toBe("informational");

        // 2. Valid DCC signed by an untrusted foreign laboratory key -> 'untrusted-signer' (warning severity, contents populated)
        const foreignKey = await DCCKey.generateKey(DCCSignatureAlgorithm.Ed25519);
        const untrusted = await verifyDigitalCalibrationCertificate(stationDccXml, { trustedKeys: [foreignKey] });
        expect(untrusted.status).toBe("untrusted-signer");
        expect(untrusted.trusted).toBe(false);
        expect(untrusted.signature).toBe("intact");
        expect(untrusted.signer).toBe("unknown");
        expect(untrusted.contentBasis).toBe("unauthenticated");
        expect(untrusted.certificateId).toBe("DE-DAKKS-DC-2026-8801");
        expect(untrusted.findings.find(f => f.code === "DCC_UNTRUSTED_SIGNER")?.severity).toBe("warning");

        // 3. Tampered signed DCC XML -> 'signature-invalid'
        const tamperedXml = stationDccXml.replace("0.18", "0.01");
        const tampered = await verifyDigitalCalibrationCertificate(tamperedXml, dccTrust);
        expect(tampered.status).toBe("signature-invalid");
        expect(tampered.findings.some(f => f.code === "DCC_SIGNATURE_INVALID")).toBe(true);

        // 4. Unsigned DCC XML -> 'unsigned'
        const unsignedXml = evDccXml.replace(/<Signature xmlns="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#">[\s\S]*?<\/Signature>/, "");
        const unsignedRes = await verifyDigitalCalibrationCertificate(unsignedXml, dccTrust);
        expect(unsignedRes.status).toBe("unsigned");
        expect(unsignedRes.findings.some(f => f.code === "DCC_UNSIGNED")).toBe(true);

        // 5. RequireHybrid policy accepts RFC 10073 composite DCC and rejects classical P-256 DCC
        const hybridPolicy: IDCCTrustPolicy = { ...dccTrust, signaturePolicy: DCCSignaturePolicy.RequireHybrid };
        const hybridOk = await verifyDigitalCalibrationCertificate(stationDccXml, hybridPolicy);
        expect(hybridOk.status).toBe("verified");
        const classicalRejected = await verifyDigitalCalibrationCertificate(evDccXml, hybridPolicy);
        expect(classicalRejected.status).toBe("signature-invalid");
        expect(classicalRejected.findings.some(f => f.code === "DCC_SIGNATURE_POLICY_UNSATISFIED")).toBe(true);

        // 6. Hash mismatch & missing certificate
        const wrongHash = await verifyDigitalCalibrationCertificate(stationDccXml, dccTrust, {
            expectedDccHash: "sha256:" + "00".repeat(32)
        });
        expect(wrongHash.status).toBe("hash-mismatch");
        expect(wrongHash.findings.some(f => f.code === "DCC_HASH_MISMATCH")).toBe(true);

        const missing = await verifyDigitalCalibrationCertificate(undefined, dccTrust, { meterId: "M-404" });
        expect(missing.status).toBe("missing-certificate");
        expect(missing.findings.some(f => f.code === "DCC_CERTIFICATE_MISSING")).toBe(true);

        // 7. XXE / DOCTYPE prohibition & XSD schema violation
        const xxeXml = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "bar">]>${stationDccXml}`;
        const xxeRes = await verifyDigitalCalibrationCertificate(xxeXml, dccTrust);
        expect(xxeRes.status).toBe("schema-invalid");

        const brokenXsdXml = stationDccXml.replace(/<dcc:customer>[\s\S]*?<\/dcc:customer>/, "");
        const brokenXsdRes = await verifyDigitalCalibrationCertificate(brokenXsdXml, dccTrust);
        expect(brokenXsdRes.status).toBe("schema-invalid");
    });

    it("covers everything of a certificate by its XML signature except comments", async () => {
        const xml   = readFixtureText("hpc-connector-degradation/hpc-station-cable-dcc.xml");
        const trust = readTrustPolicy("hpc-connector-degradation/dcc-trust-policy.json");
        const check = async (text: string): Promise<string> => {
            const result = await verifyDigitalCalibrationCertificate(text, trust);
            expect(result.trusted).toBe(result.status === "verified");
            return result.status;
        };
        const start = xml.indexOf("<Signature "), end = xml.indexOf("</Signature>") + "</Signature>".length;
        const block = xml.slice(start, end);
        expect(start).toBeGreaterThan(0);
        expect(await check(xml)).toBe("verified");

        for (const [from, to, expected] of [
            ["<dcc:measurementResults>", "<!-- harmless --><dcc:measurementResults>", ["verified"]],
            ["<si:value>",               "<si:value>1",                               ["signature-invalid"]],
            ["<dcc:measurementResults>", "<dcc:measurementResults> ",                 ["signature-invalid"]],
            ["<SignatureValue>",         "<SignatureValue>AAAA",                      ["signature-invalid"]],
            ["<SignatureValue>",         "<SignatureValue>A",                         ["signature-invalid", "schema-invalid"]],
            ["Reference URI=\"\"",       "Reference URI=\"#x\"",                      ["signature-invalid"]],
            ["<dcc:measurementResults>", "<?x?><dcc:measurementResults>",             ["signature-invalid", "schema-invalid"]]
        ] as const) {
            expect(xml).toContain(from);
            expect(expected, to).toContain(await check(xml.replace(from, to)));
        }

        // A second signature, the same or an empty one, must not hide behind the first.
        for (const second of [block, block.replace(/<SignatureValue>[^<]*/, "<SignatureValue>AAAA"), block.replace("URI=\"\"", "URI=\"#x\"")]) {
            expect(["signature-invalid", "schema-invalid"]).toContain(await check(xml.slice(0, end) + second + xml.slice(end)));
            expect(["signature-invalid", "schema-invalid"]).toContain(await check(xml.slice(0, start) + second + xml.slice(start)));
        }
        // A reference to another part of the document beside the one to the whole document.
        const reference = /<Reference [\s\S]*?<\/Reference>/.exec(block)?.[0] ?? "";
        expect(reference).not.toBe("");
        expect(["signature-invalid", "schema-invalid"]).toContain(await check(xml.replace(reference, reference + reference.replace("URI=\"\"", "URI=\"#x\""))));
        expect(await check(xml.slice(0, start) + xml.slice(end))).toBe("unsigned");
    });

    it("refuses hostile documents without an exception", async () => {
        const xml   = readFixtureText("dc-overbilling-60kwh/station-meter-dcc.xml");
        const trust = readTrustPolicy("dc-overbilling-60kwh/dcc-trust-policy.json");
        const root  = '<dcc:digitalCalibrationCertificate xmlns:dcc="https://ptb.de/dcc" schemaVersion="3.4.0-rc.4">';
        const close = "</dcc:digitalCalibrationCertificate>";
        for (const [index, text] of [
            "", "x", "<", "<a", "<a b='", "</a>", "<a>", "<a></b>", "<a/><b/>", "<a b/>", "<a b=c/>", "<a b='' b=''/>", "<p:a/>", "<a>&x;</a>",
            root, root + close, root + "&x;" + close, root + "<dcc:a>" + close, root + "]]>" + close, root + "&#0;" + close,
            root.replace("schemaVersion", "schemaVersion='3.4.0-rc.4' schemaVersion") + close,
            xml.trimEnd().slice(0, -1), xml.slice(0, xml.length >> 1), xml + "<a/>", xml + xml, xml.replace("https://ptb.de/dcc", "https://ptb.example/dcc"),
            xml.replace("https://ptb.de/si", "https://ptb.example/si"),
            xml.replace(/(<si:value[A-Za-z]*>)[^<]*/, "$1a lot"), xml.replace(/(<si:value[A-Za-z]*>)[^<]*/, "$1")
        ].entries()) {
            const result = await verifyDigitalCalibrationCertificate(text, trust);
            expect([result.status, result.trusted], `document ${index.toString()}`).toEqual(["schema-invalid", false]);
        }
        for (const depth of [1_000, 100_000]) {
            const nested = root + "<dcc:a>".repeat(depth) + "</dcc:a>".repeat(depth) + close;
            expect((await verifyDigitalCalibrationCertificate(nested, trust)).status).toBe("schema-invalid");
        }
    });

    it("rejects substituted DCCs (serial, manufacturer, model, firmware mismatch), expired/not-yet-valid certificates, out-of-range operation, and understated uncertainty", async () => {
        const stationDccXml = readFixtureText("dc-overbilling-60kwh/station-meter-dcc.xml");
        const evDccXml = readFixtureText("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml");
        const dccTrust = readTrustPolicy("dc-overbilling-60kwh/dcc-trust-policy.json");

        // 1. Device serial substitution (transplanted valid DCC from another meter!)
        const wrongSerial = await verifyDigitalCalibrationCertificate(stationDccXml, dccTrust, {
            meter: {
                "@id": "DE-CHEAP-UNVERIFIED-9999",
                manufacturer: { name: "AST International GmbH" },
                model: { name: "AST-DC650" },
                firmware: { version: "2.4.1" }
            }
        });
        expect(wrongSerial.status).toBe("device-mismatch");
        expect(wrongSerial.trusted).toBe(false);
        expect(wrongSerial.findings.some(f => f.code === "DCC_DEVICE_MISMATCH")).toBe(true);

        // Fail-closed GUM balance when station DCC failed device binding
        const failClosedBalance = evaluateDCCEnergyBalance({
            direction: "charge",
            stationDeltaJoules: new Decimal("216000000"),
            vehicleDeltaJoules: new Decimal("207360000"),
            policy: { tolerance: "1.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent" },
            stationDCC: wrongSerial
        });
        expect(failClosedBalance.budget.decision).toBe("notEvaluated");
        expect(failClosedBalance.budget.reason).toBe("UNCERTAINTY_UNAVAILABLE");

        // 2. Manufacturer, model, and firmware mismatches
        const wrongMfg = await verifyDigitalCalibrationCertificate(stationDccXml, dccTrust, {
            meter: { "@id": "DE-PTB-DC-2026-8801", manufacturer: { name: "CounterfeitMeters Ltd" } }
        });
        expect(wrongMfg.status).toBe("device-mismatch");
        expect(wrongMfg.findings.some(f => f.code === "DCC_MANUFACTURER_MISMATCH")).toBe(true);

        const wrongModel = await verifyDigitalCalibrationCertificate(stationDccXml, dccTrust, {
            meter: { "@id": "DE-PTB-DC-2026-8801", model: { name: "AST-AC11" } }
        });
        expect(wrongModel.status).toBe("device-mismatch");
        expect(wrongModel.findings.some(f => f.code === "DCC_MODEL_MISMATCH")).toBe(true);

        const wrongFirmware = await verifyDigitalCalibrationCertificate(stationDccXml, dccTrust, {
            meter: { "@id": "DE-PTB-DC-2026-8801", firmware: { version: "3.0.0-uncalibrated" } }
        });
        expect(wrongFirmware.status).toBe("firmware-mismatch");
        expect(wrongFirmware.findings.some(f => f.code === "DCC_FIRMWARE_MISMATCH")).toBe(true);

        // 3. Temporal window: session before calibration ('not-yet-valid') & after expiration ('expired')
        const beforeCal = await verifyDigitalCalibrationCertificate(stationDccXml, dccTrust, {
            meterId: "DE-PTB-DC-2026-8801",
            sessionInterval: { begin: "2026-06-14T22:00:00.000Z", end: "2026-06-14T22:40:00.000Z" }
        });
        expect(beforeCal.status).toBe("not-yet-valid");
        expect(beforeCal.findings.some(f => f.code === "DCC_NOT_YET_VALID")).toBe(true);

        const afterPeriod = await verifyDigitalCalibrationCertificate(evDccXml, dccTrust, {
            meterId: "EV-INLET-REF-4401",
            sessionInterval: { begin: "2027-09-02T10:00:00.000Z", end: "2027-09-02T10:30:00.000Z" }
        });
        expect(afterPeriod.status).toBe("expired");
        expect(afterPeriod.findings.some(f => f.code === "DCC_EXPIRED")).toBe(true);

        const ageCapExpired = await verifyDigitalCalibrationCertificate(
            stationDccXml,
            { ...dccTrust, maxCalibrationAgeDays: 90 },
            {
                meterId: "DE-PTB-DC-2026-8801",
                sessionInterval: { begin: "2026-12-10T14:00:00.000Z", end: "2026-12-10T14:40:00.000Z" }
            }
        );
        expect(ageCapExpired.status).toBe("expired");

        const invalidAgePolicy = await verifyDigitalCalibrationCertificate(
            stationDccXml,
            { ...dccTrust, maxCalibrationAgeDays: 0 },
            { meterId: "DE-PTB-DC-2026-8801" }
        );
        expect(invalidAgePolicy.status).toBe("expired");

        // 4. Operating range exceeded (580 A > 500 A max, 65 °C = 338.15 K > 328.15 K max)
        const outOfRange = await verifyDigitalCalibrationCertificate(stationDccXml, dccTrust, {
            meterId: "DE-PTB-DC-2026-8801",
            observedTelemetry: {
                currentsAmpere: [new Decimal(580)],
                voltagesVolt: [new Decimal(1050)],
                temperaturesKelvin: [new Decimal("338.15")]
            }
        });
        expect(outOfRange.status).toBe("out-of-range");
        expect(outOfRange.trusted).toBe(false);
        expect(outOfRange.rangeViolations).toHaveLength(3);
        expect(outOfRange.findings.filter(f => f.code === "DCC_OPERATING_RANGE_EXCEEDED")).toHaveLength(3);

        // 5. Anti-understatement of uncertainty (claiming ±0.05 %, k=2 when DCC certifies ±0.25 %, k=2)
        const understatedMeter = await verifyDigitalCalibrationCertificate(evDccXml, dccTrust, {
            meterId: "EV-INLET-REF-4401",
            declaredRelativeUncertaintyText: "(0.0 ±0.05) %, k=2"
        });
        expect(understatedMeter.status).toBe("uncertainty-understated");
        expect(understatedMeter.uncertaintyConsistent).toBe(false);
        expect(understatedMeter.findings.some(f => f.code === "DCC_UNCERTAINTY_UNDERSTATED")).toBe(true);

        const understatedBarePercent = await verifyDigitalCalibrationCertificate(evDccXml, dccTrust, {
            meterId: "EV-INLET-REF-4401",
            declaredRelativeUncertaintyText: "0.05 %"
        });
        expect(understatedBarePercent.status).toBe("uncertainty-understated");

        const understatedReading = await verifyDigitalCalibrationCertificate(evDccXml, dccTrust, {
            meterId: "EV-INLET-REF-4401",
            declaredSeriesUncertainties: [{
                deltaJoules: new Decimal("200000000"),
                endpointStandardUncertaintyJoules: new Decimal("10000") // 0.005 % << 0.125 %
            }]
        });
        expect(understatedReading.status).toBe("uncertainty-understated");
        expect(understatedReading.uncertaintyConsistent).toBe(false);
    });

    it("supports PEM & raw key descriptors, nested subItems, D-SI lists, ppm/one units, absolute energy uncertainty, inline dccXml, and standalone DCC handling in Chargy", async () => {
        const key = await DCCKey.generateKey(DCCSignatureAlgorithm.Ed25519);
        const pem = key.exportSubjectPublicKeyInfoPem();
        const rawHex = bytesToHex(key.exportRawPublicKey());

        const customCert = new DigitalCalibrationCertificate({
            administrativeData: new DCCAdministrativeData({
                dccSoftware: [new DCCSoftware({ name: "TestGen", release: "1.0" })],
                coreData: new DCCCoreData({
                    countryCodeISO3166_1: "DE",
                    usedLangCodeISO639_1: ["en"],
                    mandatoryLangCodeISO639_1: ["en"],
                    uniqueIdentifier: "DCC-CUSTOM-SUBITEM-01",
                    beginPerformanceDate: "2026-03-01",
                    endPerformanceDate: "2026-03-02",
                    performanceLocation: "laboratory"
                }),
                items: new DCCItemList({
                    items: [
                        new DCCItem({
                            name: "Charging Dispenser Enclosure",
                            identifications: [new DCCIdentification({ issuer: "manufacturer", value: "DISP-01" })],
                            subItems: [
                                new DCCItem({
                                    name: "Embedded DC Sub-Meter",
                                    identifications: [new DCCIdentification({ issuer: "manufacturer", value: "SUB-METER-77" })]
                                })
                            ]
                        })
                    ]
                }),
                calibrationLaboratory: new DCCCalibrationLaboratory({
                    calibrationLaboratoryCode: "LAB-77",
                    contact: new DCCContact({ name: "Lab 77", location: new DCCLocation({ city: "Berlin", countryCode: "DE" }) })
                }),
                respPersons: [new DCCRespPerson({ person: new DCCContactNotStrict({ name: "Tester" }), mainSigner: true })],
                customer: new DCCContact({ name: "Customer", location: new DCCLocation({ city: "Berlin", countryCode: "DE" }) }),
                statements: [new DCCStatementMetaData({ valid: false, conformity: "fail", period: "P1Y6M15D" })]
            }),
            measurementResults: [
                new DCCMeasurementResult({
                    name: "Composite D-SI Coverage",
                    influenceConditions: [
                        new DCCInfluenceCondition({
                            name: "Power & Kelvin Limits",
                            data: new DCCData([
                                new DCCQuantity({
                                    refType: "chargy_operatingRange",
                                    value: new DSIRealListXmlList({
                                        values: ["1000", "150000"],
                                        units: ["\\watt"]
                                    })
                                }),
                                new DCCQuantity({
                                    refType: "chargy_operatingRange",
                                    value: new DSIReal({ value: "300", unit: "\\kelvin" })
                                })
                            ])
                        })
                    ],
                    results: [
                        new DCCResult({
                            name: "Nested Lists & Units",
                            data: new DCCData([
                                new DCCList({
                                    name: "Charge Error & Absolute Uncertainty",
                                    refType: "chargy_charge",
                                    items: [
                                        new DCCQuantity({
                                            refType: "basic_measurementErrorRelative",
                                            value: new DSIReal({
                                                value: "500",
                                                unit: "\\ppm",
                                                uncertainty: new DSIStandardMU("250")
                                            })
                                        }),
                                        new DCCQuantity({
                                            refType: "chargy_absoluteEnergyUncertainty",
                                            value: new DSIReal({
                                                value: "36000",
                                                unit: "\\joule",
                                                uncertainty: new DSIExpandedMU({ valueExpandedMU: "36000", coverageFactor: "2" })
                                            })
                                        }),
                                        new DCCQuantity({
                                            value: new DSIReal({ value: "1.5", unit: "\\ohm" })
                                        })
                                    ],
                                    uncertainties: [
                                        new DCCUncertainty({
                                            content: new DCCRelativeUncertainty({
                                                value: "0.001",
                                                unit: "\\one",
                                                coverageFactor: "2"
                                            })
                                        })
                                    ]
                                })
                            ])
                        })
                    ]
                })
            ]
        });

        const signedCustomXml = await customCert.signToXmlString({ signingKey: key });
        const customHash = computeDCCSha256(signedCustomXml);

        // Verify with PEM, rawPublicKeyHex, invalid descriptor, requireFirmwareMatch=true, and failed statement
        const res = await verifyDigitalCalibrationCertificate(
            signedCustomXml,
            {
                requireFirmwareMatch: true,
                trustedKeys: [
                    { keyId: "missing-material", algorithm: DCCSignatureAlgorithm.Ed25519 },
                    { keyId: "bad-hex", algorithm: DCCSignatureAlgorithm.Ed25519, rawPublicKeyHex: "00" },
                    { keyId: "pem-key", algorithm: DCCSignatureAlgorithm.Ed25519, publicKeyPem: pem },
                    { keyId: "raw-key", algorithm: DCCSignatureAlgorithm.Ed25519, rawPublicKeyHex: rawHex }
                ]
            },
            {
                expectedDccHash: customHash,
                meterId: "SUB-METER-77",
                observedTelemetry: {
                    powersWatt: [new Decimal(200000)],
                    observedLoopResistanceOhm: new Decimal("2.5")
                }
            }
        );

        expect(res.matchedItemIdentifications).toContain("SUB-METER-77");
        expect(res.chargeCalibration?.relativePercent).toBe("0.1 %");
        expect(res.chargeCalibration?.absoluteEnergyJoules).toBe("36000 J");
        expect(res.chargeCalibration?.systematicBiasPercent).toBe("0.05 %");
        expect(res.cableResistance?.displayText).toBe("(1.5 ±0) Ω, k=1");
        expect(res.findings.map(f => f.code)).toEqual(expect.arrayContaining([
            "DCC_TRUST_KEY_INVALID",
            "DCC_FIRMWARE_MISMATCH",
            "DCC_STATEMENT_INVALID",
            "DCC_OPERATING_RANGE_EXCEEDED"
        ]));

        // Inline dccXml on a CTR session + EV_POWER_ACTIVE + °C telemetry + alignment uncertainty
        const okCert = new DigitalCalibrationCertificate({
            administrativeData: new DCCAdministrativeData({
                dccSoftware: [new DCCSoftware({ name: "TestGen", release: "1.0" })],
                coreData: new DCCCoreData({
                    countryCodeISO3166_1: "DE",
                    usedLangCodeISO639_1: ["en"],
                    mandatoryLangCodeISO639_1: ["en"],
                    uniqueIdentifier: "DCC-INLINE-01",
                    beginPerformanceDate: "2026-01-01",
                    endPerformanceDate: "2026-01-01",
                    performanceLocation: "laboratory"
                }),
                items: new DCCItemList({
                    items: [new DCCItem({
                        name: "Inline Meter",
                        identifications: [new DCCIdentification({ issuer: "manufacturer", value: "M-INLINE-1" })]
                    })]
                }),
                calibrationLaboratory: new DCCCalibrationLaboratory({
                    contact: new DCCContact({ name: "Inline Lab", location: new DCCLocation({ city: "Jena", countryCode: "DE" }) })
                }),
                respPersons: [new DCCRespPerson({ person: new DCCContactNotStrict({ name: "Signer" }) })],
                customer: new DCCContact({ name: "Cust", location: new DCCLocation({ city: "Jena", countryCode: "DE" }) })
            }),
            measurementResults: [
                new DCCMeasurementResult({
                    name: "Energy",
                    results: [
                        new DCCResult({
                            name: "Abs",
                            data: new DCCData([
                                new DCCQuantity({
                                    refType: "chargy_absoluteEnergyUncertainty",
                                    value: new DSIReal({ value: "18000", unit: "\\joule" })
                                })
                            ])
                        })
                    ]
                })
            ]
        });
        const inlineXml = await okCert.signToXmlString({ signingKey: key });

        const inlineCtr: IChargeTransparencyRecord = {
            "@id": "urn:ctr:inline:1",
            "@context": "https://open.charging.cloud/contexts/CTR+json",
            certainty: 100,
            energyMeters: [{ "@id": "M-INLINE-1", dccXml: inlineXml }],
            electricVehicles: [{
                "@id": "urn:ev:inline:1",
                energyMeters: [{ "@id": "EV-M-1", measuringPoint: "inlet", estimatedRelativeUncertainty: "0.5 %" }]
            }],
            chargingSessions: [{
                "@id": "urn:session:inline:1",
                electricVehicleId: "urn:ev:inline:1",
                measurements: [{
                    energyMeterId: "M-INLINE-1",
                    name: "ENERGY_CHARGED",
                    obis: "1-0:1.8.0",
                    unit: "kWh",
                    scale: 0,
                    alreadyScaled: true,
                    values: [
                        { timestamp: "2026-12-10T10:00:00.000Z", value: new Decimal("100.000") },
                        { timestamp: "2026-12-10T10:30:00.000Z", value: new Decimal("110.000") }
                    ]
                }],
                evMeasurements: [
                    {
                        energyMeterId: "EV-M-1",
                        name: "EV_ENERGY_CHARGED",
                        obis: "1-0:1.8.0*255",
                        measuringPoint: "inlet",
                        direction: "charge",
                        independentOfEVSE: true,
                        values: [
                            { timestamp: "2026-12-10T10:00:00.000Z", value: "(50.000 ±0.010) kWh, k=2", contextTelemetry: { batteryTemperature: "25 °C" } },
                            { timestamp: "2026-12-10T10:30:00.000Z", value: "(60.000 ±0.010) kWh, k=2", contextTelemetry: { batteryTemperature: "28 °C" } }
                        ]
                    },
                    {
                        energyMeterId: "EV-M-1",
                        name: "EV_POWER_ACTIVE",
                        obis: "1-0:1.7.0*255",
                        valueType: "gauge",
                        measuringPoint: "inlet",
                        direction: "charge",
                        independentOfEVSE: true,
                        values: [{ timestamp: "2026-12-10T10:15:00.000Z", value: "20 kW" }]
                    }
                ]
            }]
        };

        const firstInlineSession = inlineCtr.chargingSessions?.[0];
        expect(firstInlineSession).toBeDefined();
        if (firstInlineSession !== undefined) {
            const inlineSessionRes = await verifySessionDCCs(
                firstInlineSession,
                inlineCtr,
                { trustedKeys: [{ algorithm: DCCSignatureAlgorithm.Ed25519, publicKeyPem: pem }] },
                { energyBalance: { tolerance: "0.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent", alignmentUncertainty: "1000 J" } }
            );
            expect(inlineSessionRes.status).toBe("verified");
            expect(inlineSessionRes.chargeBalance?.budget.decision).toBe("conforming");

            const withAlign = evaluateDCCEnergyBalance({
                direction: "charge",
                stationDeltaJoules: new Decimal("36000000"),
                vehicleBeginText: "(50.000 ±0.010) kWh, k=2",
                vehicleEndText: "(60.000 ±0.010) kWh, k=2",
                vehicleDeltaJoules: new Decimal("36000000"),
                policy: { tolerance: "0.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent", alignmentUncertainty: "1000 J" },
                stationDCC: inlineSessionRes.stationMeters["M-INLINE-1"],
                includeAlignmentUncertainty: true
            });
            expect(withAlign.budget.decision).toBe("conforming");
        }

        // Standalone DCC XML passed to Chargy without any CTR returns NoChargeTransparencyRecordsFound
        const chargy = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["en"] });
        const standalone = await chargy.DetectAndConvertContentFormat([
            { name: "only-dcc.xml", type: "application/xml", data: new TextEncoder().encode(inlineXml) }
        ]);
        expect(standalone).toMatchObject({ status: SessionVerificationResult.NoChargeTransparencyRecordsFound });

        // Session without any DCC claims returns 'not-evaluated'; untrusted vehicleDCC fails closed in evaluateDCCEnergyBalance
        const plainCtr: IChargeTransparencyRecord = {
            "@id": "urn:ctr:plain:1",
            "@context": "https://open.charging.cloud/contexts/CTR+json",
            certainty: 100,
            chargingPools: [{
                "@id": "urn:pool:top:1",
                chargingStations: [{ "@id": "urn:st:top:1", energyMeters: [{ "@id": "M-POOL-1" }] }]
            }],
            chargingStationOperators: [{
                "@id": "urn:cso:1",
                description: { en: "CSO" },
                chargingPools: [{
                    "@id": "urn:pool:1",
                    chargingStations: [{
                        "@id": "urn:st:1",
                        EVSEs: [{ "@id": "DE*OCC*E1", energyMeters: [{ "@id": "M-PLAIN-1" }] }]
                    }]
                }]
            }],
            chargingSessions: [{
                "@id": "urn:session:plain:1",
                measurements: [{
                    energyMeterId: "M-PLAIN-1",
                    name: "ENERGY_CHARGED",
                    obis: "1-0:1.8.0",
                    unit: "kWh",
                    scale: 0,
                    alreadyScaled: true,
                    values: [
                        { timestamp: "2026-12-10T10:00:00.000Z", value: new Decimal("10.0") },
                        { timestamp: "2026-12-10T10:15:00.000Z", value: new Decimal("15.0") }
                    ]
                }]
            }]
        };
        const plainSession = plainCtr.chargingSessions?.[0];
        if (plainSession !== undefined) {
            const notEvaluated = await verifySessionDCCs(plainSession, plainCtr, { trustedKeys: [key] });
            expect(notEvaluated.status).toBe("not-evaluated");
        }

        const untrustedEvBalance = evaluateDCCEnergyBalance({
            direction: "discharge",
            stationDeltaJoules: new Decimal("36000000"),
            vehicleDeltaJoules: new Decimal("36000000"),
            policy: { tolerance: "0.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent" },
            stationDCC: res,
            vehicleDCC: res
        });
        expect(untrustedEvBalance.budget.decision).toBe("notEvaluated");

        const invalidVehicleTextBalance = evaluateDCCEnergyBalance({
            direction: "charge",
            stationDeltaJoules: new Decimal("36000000"),
            vehicleBeginText: "not-a-quantity",
            vehicleEndText: "not-a-quantity",
            vehicleDeltaJoules: new Decimal("36000000"),
            policy: { tolerance: "0.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent" }
        });
        expect(invalidVehicleTextBalance.budget.decision).toBe("notEvaluated");
    });

    it("VerificationReport v6 binds DCC trust policy, meters, GUM balances, connector diagnostics, decision log v2, COSE & VEP replay and rejects tampering", async () => {
        const schemaV5Disk = JSON.parse(readFileSync(path.resolve(process.cwd(), "schemas/verification-report-v5.schema.json"), "utf8")) as Record<string, unknown>;
        const schemaV6Disk = JSON.parse(readFileSync(path.resolve(process.cwd(), "schemas/verification-report-v6.schema.json"), "utf8")) as Record<string, unknown>;
        const logSchemaV1 = JSON.parse(readFileSync(path.resolve(process.cwd(), "schemas/verification-decision-log-v1.schema.json"), "utf8")) as Record<string, unknown>;
        const logSchemaV2 = JSON.parse(readFileSync(path.resolve(process.cwd(), "schemas/verification-decision-log-v2.schema.json"), "utf8")) as Record<string, unknown>;
        expect(schemaV5Disk).toEqual(verificationReportSchemaV5);
        expect(schemaV6Disk).toEqual(verificationReportSchemaV6);

        const ajv = new Ajv();
        const validateV5 = ajv.compile(schemaV5Disk);
        const validateV6 = ajv.compile(schemaV6Disk);
        const validateLogV1 = ajv.compile(logSchemaV1);
        const validateLogV2 = ajv.compile(logSchemaV2);

        const balancePolicy: IEnergyBalancePolicy = {
            tolerance: "1.2 kWh",
            coverageFactor: "2",
            unlistedCorrelations: "independent"
        };
        const sessionBytes = readFixtureBytes("dc-overbilling-60kwh/session.json");
        const stationDccBytes = readFixtureBytes("dc-overbilling-60kwh/station-meter-dcc.xml");
        const evDccBytes = readFixtureBytes("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml");
        const dccTrust = readTrustPolicy("dc-overbilling-60kwh/dcc-trust-policy.json");
        const evPublicKeys = collectDocumentPublicKeys(JSON.parse(readFixtureText("dc-overbilling-60kwh/session.json")) as IChargeTransparencyRecord);

        const files = [
            { name: "session.json", type: "application/json", data: sessionBytes },
            { name: "station-meter-dcc.xml", type: "application/xml", data: stationDccBytes },
            { name: "ev-inlet-meter-dcc.xml", type: "application/xml", data: evDccBytes }
        ];
        const verificationOptions = {
            validationRules: { chargingSession: { energyBalance: balancePolicy } },
            evPublicKeys,
            dccTrust
        };

        const report = await createVerificationReport(files, verificationOptions);
        expect(report["@context"]).toBe(verificationReportContextV6);
        expect(validateV6(report)).toBe(true);
        expect(report.policy.dccTrustSha256).toMatch(/^[0-9a-f]{64}$/);
        expect(await reproduceVerificationReport(report, files, verificationOptions)).toBe(true);

        const session = report.sessions[0];
        expect(session?.dccVerification?.status).toBe("warning");
        expect(session?.dccVerification?.declaredMeters).toHaveLength(2);
        expect(session?.dccVerification?.meters).toHaveLength(2);
        expect(session?.dccVerification?.meters[0]).toMatchObject({
            binding: "match",
            schema: "valid",
            signature: "intact",
            signer: "trusted",
            contentBasis: "authenticated",
            trusted: true
        });
        expect(session?.dccVerification?.balances.charge?.stationDCCTrusted).toBe(true);
        expect(session?.dccVerification?.balances.charge?.vehicleDCCTrusted).toBe(true);
        expect(session?.dccVerification?.balances.charge?.budget.decision).toBe("nonConforming");
        expect(session?.dccVerification?.balances.charge?.budget.expandedUncertainty).toBe("648000 J");

        // Decision log v2 indexes both DCC.Certificate per-meter rules (with C2 pointers) and the DCC-authenticated GUM balance
        const decisionLog = createVerificationDecisionLog(report);
        expect(decisionLog["@context"]).toBe(verificationDecisionLogContextV2);
        expect(validateLogV2(decisionLog)).toBe(true);
        expect(verifyVerificationDecisionLog(serializeVerificationDecisionLog(decisionLog), report)).toBe(true);
        const dccCertDecisions = decisionLog.decisions.filter(d => d.ruleId === "DCC.Certificate");
        expect(dccCertDecisions).toHaveLength(2);
        expect(dccCertDecisions[0]).toMatchObject({
            ruleId: "DCC.Certificate",
            implementation: "DCCVerification.ts",
            result: "verified"
        });
        expect(dccCertDecisions[0]?.evidence).toEqual(expect.arrayContaining([
            "/sessions/0/dccVerification/meters/0/binding",
            "/sessions/0/dccVerification/meters/0/schema",
            "/sessions/0/dccVerification/meters/0/signature",
            "/sessions/0/dccVerification/meters/0/signer",
            "/policy/dccTrustSha256"
        ]));
        const balanceDecision = decisionLog.decisions.find(d => d.ruleId === "Metrology.EnergyBalance");
        expect(balanceDecision).toMatchObject({
            result: "nonConforming",
            reason: "OUTSIDE_TOLERANCE",
            guardBand: { direction: "charge", tolerance: "1.2 kWh", expandedUncertainty: "648000 J" }
        });
        expect(balanceDecision?.evidence).toContain("/sessions/0/dccVerification/balances/charge");
        expect(balanceDecision?.evidence).toContain("/policy/dccTrustSha256");

        // mCBOR + COSE_Sign1 + VEP packaging and offline replay (explicit policy & approvedPolicySha256)
        expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report))).toEqual(report);
        const signingKey = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(9), { algorithm: CoseAlgorithms.ES384 });
        const coseBytes = signVerificationReportCose(report, signingKey);
        expect(verifyVerificationReportCose(coseBytes, signingKey.publicKey())).toEqual({
            verified: true,
            algorithm: "ES384",
            report
        });

        const vepBytes = await createVerificationEvidencePackage(files, {
            verification: verificationOptions,
            signing: { manifestKey: signingKey, reportKey: signingKey }
        });
        const trust = { trustedManifestSigner: signingKey.publicKey(), trustedReportSigner: signingKey.publicKey() };
        const opened = decodeVerificationEvidencePackage(vepBytes, trust);
        expect(opened.report).toEqual(report);
        expect((await reproduceEvidencePackage(vepBytes, { trust, verification: verificationOptions })).reproduced).toBe(true);
        expect((await reproduceEvidencePackage(vepBytes, { trust, approvedPolicySha256: evidencePolicySha256(verificationOptions) })).reproduced).toBe(true);
        expect((await reproduceEvidencePackage(vepBytes, { trust })).reproduced).toBe(false);

        // v6 without energyBalance (Scenario 2: HPC connector degradation) + live DCCKey snapshot
        const hpcFiles = [
            { name: "session.json", type: "application/json", data: readFixtureBytes("hpc-connector-degradation/session.json") },
            { name: "hpc-station-cable-dcc.xml", type: "application/xml", data: readFixtureBytes("hpc-connector-degradation/hpc-station-cable-dcc.xml") }
        ];
        const hpcReport = await createVerificationReport(hpcFiles, {
            dccTrust: readTrustPolicy("hpc-connector-degradation/dcc-trust-policy.json"),
            evPublicKeys: collectDocumentPublicKeys(JSON.parse(readFixtureText("hpc-connector-degradation/session.json")) as IChargeTransparencyRecord)
        });
        expect(hpcReport["@context"]).toBe(verificationReportContextV6);
        expect(validateV6(hpcReport)).toBe(true);
        expect(hpcReport.sessions[0]?.energyBalances).toBeUndefined();
        expect(hpcReport.sessions[0]?.dccVerification?.connectorCheck).toMatchObject({
            status: "degraded",
            peakExcessHeatPowerWatts: "864 W",
            estimatedUncompensatedLossKWh: "0.432 kWh"
        });

        // Archived v5 report (stripped of v6-only fields) remains schema-valid, produces DecisionLog v1, and replays byte-for-byte!
        const archivedV5Obj = JSON.parse(serializeVerificationReport(report)) as {
            "@context": string;
            sessions: { dccVerification: { declaredMeters?: unknown; meters: Record<string, unknown>[] } }[];
        };
        archivedV5Obj["@context"] = verificationReportContextV5;
        const v5Dcc = archivedV5Obj.sessions[0]?.dccVerification;
        if (v5Dcc !== undefined) {
            delete v5Dcc.declaredMeters;
            for (const m of v5Dcc.meters) {
                delete m["binding"];
                delete m["schema"];
                delete m["signature"];
                delete m["signer"];
                delete m["contentBasis"];
            }
        }
        const archivedV5 = parseVerificationReport(JSON.stringify(archivedV5Obj));
        expect(validateV5(archivedV5)).toBe(true);
        const v5DecisionLog = createVerificationDecisionLog(archivedV5);
        expect(validateLogV1(v5DecisionLog)).toBe(true);
        expect(v5DecisionLog.decisions.some(d => d.ruleId === "DCC.Certificate")).toBe(false);
        expect(await reproduceVerificationReport(archivedV5, files, verificationOptions)).toBe(true);

        // Live DCCKey snapshot normalization
        const liveKey = await DCCKey.generateKey(DCCSignatureAlgorithm.Ed25519);
        const snap = snapshotDCCTrustPolicy({ trustedKeys: [liveKey], certificates: [{ name: "a.xml", xml: "<x/>" }] });
        expect(snap.trustedKeys[0]?.spkiHex).toBe(bytesToHex(liveKey.exportSubjectPublicKeyInfo()));
        expect(snap.certificates?.[0]?.xml).toBe("<x/>");

        // Strict parseVerificationReport tamper rejection on v6 invariants
        const canonical = serializeVerificationReport(report);
        expect(() => parseVerificationReport(canonical.replace('"decision":"nonConforming"', '"decision":"conforming"'))).toThrow(/DCC energy uncertainty budget/);

        interface MutableDCC {
            status: string;
            declaredMeters: Record<string, unknown>[];
            meters: Record<string, unknown>[];
            balances: { charge: Record<string, unknown> | null; discharge: Record<string, unknown> | null };
        }
        const mutateDcc = (fn: (dcc: MutableDCC) => void): string => {
            const copy = JSON.parse(canonical) as { sessions: { dccVerification: MutableDCC }[] };
            const dcc = copy.sessions[0]?.dccVerification;
            if (dcc !== undefined) fn(dcc);
            return JSON.stringify(copy);
        };

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.meters[0]) dcc.meters[0]["status"] = "expired";
        }))).toThrow(/Inconsistent DCC meter trust flag/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.meters[0]) dcc.meters.push(structuredClone(dcc.meters[0]));
        }))).toThrow(/Duplicate DCC meter entry/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.declaredMeters[0]) dcc.declaredMeters.push(structuredClone(dcc.declaredMeters[0]));
        }))).toThrow(/Duplicate declared DCC meter entry/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.meters[0]) dcc.meters[0]["sha256"] = null;
        }))).toThrow(/Inconsistent DCC certificate digest/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.meters[0]) dcc.meters[0]["uncertaintyConsistent"] = false;
        }))).toThrow(/unresolved violations/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.meters[0]) {
                dcc.meters[0]["status"] = "untrusted-signer";
                dcc.meters[0]["trusted"] = false;
                dcc.meters[0]["signer"] = "noTrustAnchors";
                dcc.meters[0]["contentBasis"] = "authenticated";
            }
            dcc.balances.charge = null;
        }))).toThrow(/Authenticated DCC contentBasis/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.meters[0]) {
                dcc.meters[0]["status"] = "missing-certificate";
                dcc.meters[0]["trusted"] = false;
                dcc.meters[0]["sha256"] = null;
                dcc.meters[0]["signature"] = "unsigned";
                dcc.meters[0]["signer"] = "noTrustAnchors";
                dcc.meters[0]["contentBasis"] = "unauthenticated";
                dcc.meters[0]["schema"] = "valid";
            }
            dcc.balances.charge = null;
        }))).toThrow(/Missing DCC certificate cannot be schema-valid or authenticated/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.meters[0]) {
                dcc.meters[0]["signature"] = "notCheckable";
            }
        }))).toThrow(/Authenticated DCC contentBasis/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.balances.charge) dcc.balances.charge["stationDCCTrusted"] = false;
        }))).toThrow(/without trusted DCC/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            if (dcc.balances.charge) dcc.balances.charge["stationMeterId"] = "UNKNOWN-METER";
        }))).toThrow(/Unproven trusted station DCC/);

        expect(() => parseVerificationReport(mutateDcc(dcc => {
            dcc.meters = [];
            dcc.balances.charge = null;
            dcc.status = "verified";
        }))).toThrow(/without evaluated meters/);
    });

    it("buildDCCSessionDetailSummary returns a pure DOM-free, language-neutral summary and i18n.json maps every DCC finding code", async () => {
        const balancePolicy: IEnergyBalancePolicy = {
            tolerance: "1.2 kWh",
            coverageFactor: "2",
            unlistedCorrelations: "independent"
        };

        // 1. Every DCC_* code emitted in src/DCC*.ts is registered in dccFindingCodes & i18n.json (zero HTML, zero missing locales)
        const dccSource = readdirSync(path.resolve(process.cwd(), "src")).filter(name => /^DCC\w+\.ts$/.test(name)).
            map(name => readFileSync(path.resolve(process.cwd(), "src", name), "utf8")).join("\n");
        const emittedCodes = new Set<string>();
        for (const match of dccSource.matchAll(/"(DCC_[A-Z0-9_]+)"/g)) {
            if (match[1] !== undefined) emittedCodes.add(match[1]);
        }
        expect([...emittedCodes].sort()).toEqual([...dccFindingCodes].sort());

        const i18nRecord = coreI18n as Readonly<Record<string, { readonly de?: string; readonly en?: string }>>;
        const chargy = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["de", "en"] });
        for (const code of dccFindingCodes) {
            const entry = i18nRecord[code];
            expect(entry, `Missing i18n.json entry for ${code}`).toBeDefined();
            expect(typeof entry?.de).toBe("string");
            expect(typeof entry?.en).toBe("string");
            expect(entry?.de?.trim().length ?? 0).toBeGreaterThan(15);
            expect(entry?.en?.trim().length ?? 0).toBeGreaterThan(15);
            expect(entry?.de).not.toBe(entry?.en);
            expect(entry?.de).not.toMatch(/<[a-zA-Z][^>]*>/);
            expect(entry?.en).not.toMatch(/<[a-zA-Z][^>]*>/);

            const resolved = chargy.GetMultilanguageText(code);
            expect(resolved["de"]).toBe(entry?.de);
            expect(resolved["en"]).toBe(entry?.en);
        }

        // 2. Scenario 1 summary via full Chargy import + buildEVSessionDetailSummary
        const s1Ctr = JSON.parse(readFixtureText("dc-overbilling-60kwh/session.json")) as IChargeTransparencyRecord;
        const s1Chargy = createTestChargy(Chargy, {
            i18n: coreI18n,
            uiLanguages: ["en", "de"],
            validationRules: { chargingSession: { energyBalance: balancePolicy } },
            evPublicKeys: collectDocumentPublicKeys(s1Ctr),
            dccTrust: readTrustPolicy("dc-overbilling-60kwh/dcc-trust-policy.json")
        });
        const s1Imported = await s1Chargy.DetectAndConvertContentFormat([
            { name: "session.json", type: "application/json", data: readFixtureBytes("dc-overbilling-60kwh/session.json") },
            { name: "station-meter-dcc.xml", type: "application/xml", data: readFixtureBytes("dc-overbilling-60kwh/station-meter-dcc.xml") },
            { name: "ev-inlet-meter-dcc.xml", type: "application/xml", data: readFixtureBytes("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml") }
        ]);
        expect(IsAChargeTransparencyRecord(s1Imported)).toBe(true);
        if (!IsAChargeTransparencyRecord(s1Imported)) return;
        const s1Ev = s1Imported.chargingSessions?.[0]?.evVerificationResult;
        expect(s1Ev).toBeDefined();
        if (s1Ev === undefined) return;

        const s1EvSummary = buildEVSessionDetailSummary(s1Ev);
        const s1Dcc: IDCCSessionDetailSummary | undefined = s1EvSummary.dcc;
        expect(s1Dcc).toBeDefined();
        expect(s1Dcc?.status).toBe("warning");
        expect(s1Dcc?.totalMetersCount).toBe(2);
        expect(s1Dcc?.verifiedMetersCount).toBe(2);
        expect(s1Dcc?.quantumResistantMetersCount).toBe(1);
        expect(s1Dcc?.hybridProtectedMetersCount).toBe(1);
        expect(s1Dcc?.meters[0]).toMatchObject({
            role: "station",
            meterId: "DE-PTB-DC-2026-8801",
            status: "verified",
            trusted: true,
            isHybridProtected: true,
            isQuantumResistant: true,
            chargeRelativeUncertainty: "0.18 %",
            chargeCoverageFactor: "2",
            validUntilDate: "2028-06-14"
        });
        expect(s1Dcc?.meters[1]).toMatchObject({
            role: "vehicle",
            meterId: "EV-INLET-REF-4401",
            status: "verified",
            trusted: true,
            chargeRelativeUncertainty: "0.25 %",
            chargeCoverageFactor: "2"
        });
        expect(s1Dcc?.chargeBalance).toMatchObject({
            direction: "charge",
            stationDCCTrusted: true,
            vehicleDCCTrusted: true,
            decision: "nonConforming",
            reason: "OUTSIDE_TOLERANCE",
            residual: "8640000 J",
            residualKWh: "2.4 kWh",
            combinedStandardUncertainty: "324000 J",
            combinedStandardUncertaintyKWh: "0.09 kWh",
            expandedUncertainty: "648000 J",
            expandedUncertaintyKWh: "0.18 kWh",
            findingCodes: ["DCC_BALANCE_NON_CONFORMING"]
        });
        expect(s1Dcc?.findingCodes).toContain("DCC_BALANCE_NON_CONFORMING");
        expect(s1EvSummary.findingCodes).toContain("DCC_BALANCE_NON_CONFORMING");
        // Pure JSON-serializable, DOM-free value equality
        expect(JSON.parse(JSON.stringify(s1EvSummary))).toEqual(s1EvSummary);
        expect(JSON.stringify(s1EvSummary)).not.toMatch(/<[a-zA-Z][^>]*>/);

        // 3. Scenario 2 (HPC connector degradation) & Scenario 3 (V2G asymmetric bias) summaries
        const s2Ctr = JSON.parse(readFixtureText("hpc-connector-degradation/session.json")) as IChargeTransparencyRecord;
        const s2Session = s2Ctr.chargingSessions?.[0];
        expect(s2Session).toBeDefined();
        if (s2Session === undefined) return;
        const s2DccRaw = await verifySessionDCCs(
            s2Session,
            s2Ctr,
            {
                ...readTrustPolicy("hpc-connector-degradation/dcc-trust-policy.json"),
                certificates: [{ name: "hpc-station-cable-dcc.xml", xml: readFixtureBytes("hpc-connector-degradation/hpc-station-cable-dcc.xml") }]
            }
        );
        const s2Summary = buildDCCSessionDetailSummary(s2DccRaw);
        expect(s2Summary.status).toBe("warning");
        expect(s2Summary.meters[0]?.cableResistance).toBe("(1.1 ±0.05) mΩ, k=2");
        expect(s2Summary.connectorCheck).toEqual({
            status: "degraded",
            calibratedResistance: "(1.1 ±0.05) mΩ, k=2",
            observedResistance: "6.5 mΩ",
            excessResistanceOhm: "0.0054",
            peakExcessHeatPowerWatts: "864 W",
            estimatedUncompensatedLossKWh: "0.432 kWh"
        });

        const s3Ctr = JSON.parse(readFixtureText("v2g-asymmetric-bias/session.json")) as IChargeTransparencyRecord;
        const s3Session = s3Ctr.chargingSessions?.[0];
        expect(s3Session).toBeDefined();
        if (s3Session === undefined) return;
        const s3DccRaw = await verifySessionDCCs(
            s3Session,
            s3Ctr,
            {
                ...readTrustPolicy("v2g-asymmetric-bias/dcc-trust-policy.json"),
                certificates: [{ name: "v2g-station-meter-dcc.xml", xml: readFixtureBytes("v2g-asymmetric-bias/v2g-station-meter-dcc.xml") }]
            },
            { energyBalance: { tolerance: "0.5 kWh", coverageFactor: "2", unlistedCorrelations: "independent" } }
        );
        const s3Summary = buildDCCSessionDetailSummary(s3DccRaw);
        expect(s3Summary.meters[0]).toMatchObject({
            chargeSystematicBiasPercent: "1.4 %",
            dischargeSystematicBiasPercent: "-1.4 %",
            v2gRoundTripBiasPercent: "2.8 %"
        });
        expect(s3Summary.chargeBalance?.estimatedStationSystematicBiasKWh).toBe("0.7 kWh");
        expect(s3Summary.chargeBalance?.biasCorrectedResidualKWh).toBe("0 kWh");
        expect(s3Summary.dischargeBalance?.estimatedStationSystematicBiasKWh).toBe("-0.7 kWh");
        expect(s3Summary.dischargeBalance?.biasCorrectedResidualKWh).toBe("0 kWh");

        // 4. Deterministic sorting, absolute uncertainties, negative/null/invalid budget strings, and healthy minimal connector check
        const baseMeter: IDCCVerificationResult = {
            status: "verified",
            trusted: true,
            binding: "match",
            schema: "valid",
            signature: "intact",
            signer: "trusted",
            contentBasis: "authenticated",
            sha256: "a".repeat(64),
            certificateId: "CERT-A",
            schemaVersion: "3.4.0-rc.4",
            laboratoryName: "Lab",
            laboratoryCode: "LAB-1",
            beginPerformanceDate: "2026-01-01",
            endPerformanceDate: "2026-01-02",
            validUntilDate: "2028-01-02",
            signatureAlgorithms: [DCCSignatureAlgorithm.Ed25519],
            isHybridProtected: false,
            isQuantumResistant: false,
            matchedItemIdentifications: ["SN-1"],
            matchedModel: "M-1",
            matchedFirmwareVersions: ["1.0"],
            calibratedRanges: [],
            rangeViolations: [],
            uncertaintyConsistent: true,
            chargeCalibration: { absoluteEnergyJoules: "36000 J", coverageFactor: "2" },
            dischargeCalibration: { absoluteEnergyJoules: "18000 J", coverageFactor: "2" },
            findings: [{ code: "DCC_V2G_ASYMMETRIC_BIAS", severity: "warning", details: "bias" }]
        };
        const synthetic: ISessionDCCVerificationResult = {
            status: "warning",
            declaredMeters: [],
            stationMeters: {
                "ST-Z": baseMeter,
                "ST-A": { ...baseMeter, status: "expired", trusted: false, contentBasis: "authenticated", sha256: "b".repeat(64) }
            },
            evMeters: {
                "EV-Z": baseMeter,
                "EV-A": { ...baseMeter, sha256: "c".repeat(64) }
            },
            chargeBalance: {
                direction: "charge",
                budget: {
                    terms: [],
                    residual: "-3600000 J",
                    varianceJoulesSquared: null,
                    combinedStandardUncertainty: null,
                    expandedUncertainty: "not-a-joule-string",
                    decision: "notEvaluated",
                    reason: "MISSING_UNCERTAINTY"
                },
                findings: []
            },
            connectorCheck: {
                status: "withinCalibratedBounds",
                calibratedResistance: "(1.1 ±0.05) mΩ, k=2",
                observedResistance: "1.12 mΩ",
                excessResistanceOhm: "0.00002"
            },
            findings: []
        };
        const synSummary = buildDCCSessionDetailSummary(synthetic);
        expect(synSummary.meters.map(m => `${m.role}:${m.meterId}`)).toEqual([
            "station:ST-A",
            "station:ST-Z",
            "vehicle:EV-A",
            "vehicle:EV-Z"
        ]);
        expect(synSummary.totalMetersCount).toBe(4);
        expect(synSummary.verifiedMetersCount).toBe(3);
        expect(synSummary.meters[1]?.chargeAbsoluteUncertaintyJoules).toBe("36000 J");
        expect(synSummary.meters[1]?.dischargeAbsoluteUncertaintyJoules).toBe("18000 J");
        expect(synSummary.chargeBalance?.residualKWh).toBe("-1 kWh");
        expect(synSummary.chargeBalance?.combinedStandardUncertaintyKWh).toBeNull();
        expect(synSummary.chargeBalance?.expandedUncertaintyKWh).toBeNull();
        expect(synSummary.connectorCheck?.peakExcessHeatPowerWatts).toBeUndefined();
        expect(synSummary.findingCodes).toEqual(["DCC_V2G_ASYMMETRIC_BIAS"]);
    });

    it("verifies binary mCBOR-DCC v1 (COSE_Sign Tag 98, dual-hybrid co-signatures, preserved XMLDSig Tag 55799) and HashML-DSA / HashSLH-DSA profiles across Chargy, VerificationReport v6, and VEP replay", async () => {
        const parsedFixture = DigitalCalibrationCertificate.parse(readFixtureText("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml"));
        const unsignedCert = new DigitalCalibrationCertificate({
            schemaVersion: parsedFixture.schemaVersion,
            administrativeData: parsedFixture.administrativeData,
            measurementResults: parsedFixture.measurementResults
        });

        const edKey = await DCCKey.generateKey(DCCSignatureAlgorithm.Ed25519);
        const hashMlKey = await DCCKey.generateKey(DCCSignatureAlgorithm.HASH_ML_DSA_44_WITH_SHA512);
        const hashSlhKey = await DCCKey.generateKey(DCCSignatureAlgorithm.HASH_SLH_DSA_SHA2_128F_WITH_SHA256);
        const foreignKey = await DCCKey.generateKey(DCCSignatureAlgorithm.Ed25519);

        // 1. Dual-hybrid COSE_Sign (Tag 98): Ed25519 + HashML-DSA-44-with-SHA512
        const dualHybridMcbor = await unsignedCert.signHybridDualToMcborBytes(edKey, hashMlKey);
        expect(isDigitalCalibrationCertificateMcbor(dualHybridMcbor)).toBe(true);
        expect(isDigitalCalibrationCertificateXml(dualHybridMcbor)).toBe(false);
        expect(isDigitalCalibrationCertificate(dualHybridMcbor)).toBe(true);
        expect(isDigitalCalibrationCertificateMcbor(new Uint8Array([0xd2, 0x84, 0x40, 0xa0]))).toBe(false);

        const dualVerified = await verifyDigitalCalibrationCertificate(
            dualHybridMcbor,
            { trustedKeys: [edKey, hashMlKey], signaturePolicy: DCCSignaturePolicy.RequireHybrid },
            { meterId: "EV-INLET-REF-4401", expectedDccHash: "sha256:" + computeDCCSha256(dualHybridMcbor) }
        );
        expect(dualVerified.status).toBe("verified");
        expect(dualVerified.trusted).toBe(true);
        expect(dualVerified.isHybridProtected).toBe(true);
        expect(dualVerified.isQuantumResistant).toBe(true);
        expect(dualVerified.signatureAlgorithms).toEqual([
            DCCSignatureAlgorithm.Ed25519,
            DCCSignatureAlgorithm.HASH_ML_DSA_44_WITH_SHA512
        ]);
        expect(dualVerified.chargeCalibration?.relativePercent).toBe("0.25 %");

        // 2. Self-Described Tag 55799 wrapping COSE_Sign Tag 98 with RFC 9909 HashSLH-DSA
        const rawUnsignedMcbor = unsignedCert.toMcborBytes();
        expect(isDigitalCalibrationCertificateMcbor(rawUnsignedMcbor)).toBe(true);
        const unsignedRes = await verifyDigitalCalibrationCertificate(rawUnsignedMcbor, { trustedKeys: [edKey] });
        expect(unsignedRes.status).toBe("unsigned");
        expect(unsignedRes.findings.some(f => f.code === "DCC_UNSIGNED")).toBe(true);

        const hashSlhMcbor = await DCCMcborSignature.sign(rawUnsignedMcbor, { signingKey: hashSlhKey });
        expect(hashSlhMcbor.subarray(0, 2)).toEqual(new Uint8Array([0xd8, 0x62]));
        const slhVerified = await verifyDigitalCalibrationCertificate(
            hashSlhMcbor,
            { trustedKeys: [hashSlhKey], signaturePolicy: DCCSignaturePolicy.RequirePostQuantum },
            { meterId: "EV-INLET-REF-4401" }
        );
        expect(slhVerified.status).toBe("verified");
        expect(slhVerified.trusted).toBe(true);
        expect(slhVerified.isQuantumResistant).toBe(true);
        expect(slhVerified.isHybridProtected).toBe(false);
        expect(slhVerified.signatureAlgorithms).toEqual([DCCSignatureAlgorithm.HASH_SLH_DSA_SHA2_128F_WITH_SHA256]);

        const selfDescribedCose = Uint8Array.of(0xd9, 0xd9, 0xf7, ...hashSlhMcbor);
        const selfDescribedVerified = await verifyDigitalCalibrationCertificate(
            selfDescribedCose,
            { trustedKeys: [hashSlhKey], signaturePolicy: DCCSignaturePolicy.RequirePostQuantum },
            { meterId: "EV-INLET-REF-4401" }
        );
        expect(selfDescribedVerified.status).toBe("verified");
        expect(selfDescribedVerified.trusted).toBe(true);

        // Negative checks on COSE_Sign mCBOR-DCC: no anchors, untrusted signer, unsatisfied RequireHybrid, tampered bytes, malformed CBOR
        const noAnchorsMcbor = await verifyDigitalCalibrationCertificate(hashSlhMcbor, { trustedKeys: [] });
        expect(noAnchorsMcbor.status).toBe("untrusted-signer");
        expect(noAnchorsMcbor.findings.some(f => f.code === "DCC_NO_TRUST_ANCHORS")).toBe(true);

        const untrustedMcbor = await verifyDigitalCalibrationCertificate(hashSlhMcbor, { trustedKeys: [foreignKey] });
        expect(untrustedMcbor.status).toBe("untrusted-signer");
        expect(untrustedMcbor.findings.some(f => f.code === "DCC_UNTRUSTED_SIGNER")).toBe(true);

        const policyFailMcbor = await verifyDigitalCalibrationCertificate(hashSlhMcbor, {
            trustedKeys: [hashSlhKey],
            signaturePolicy: DCCSignaturePolicy.RequireHybrid
        });
        expect(policyFailMcbor.status).toBe("signature-invalid");
        expect(policyFailMcbor.findings.some(f => f.code === "DCC_SIGNATURE_POLICY_UNSATISFIED")).toBe(true);

        const tamperedMcbor = Uint8Array.from(hashSlhMcbor);
        tamperedMcbor[tamperedMcbor.length - 1] = (tamperedMcbor[tamperedMcbor.length - 1] ?? 0) ^ 0xff;
        const tamperedRes = await verifyDigitalCalibrationCertificate(tamperedMcbor, { trustedKeys: [hashSlhKey] });
        expect(tamperedRes.status).toBe("signature-invalid");
        expect(tamperedRes.findings.some(f => f.code === "DCC_SIGNATURE_INVALID")).toBe(true);

        const truncatedMcbor = new Uint8Array([0xd8, 0x62, 0xff]);
        expect(isDigitalCalibrationCertificateMcbor(truncatedMcbor)).toBe(false);
        const badCborRes = await verifyDigitalCalibrationCertificate(truncatedMcbor, { trustedKeys: [edKey] });
        expect(badCborRes.status).toBe("schema-invalid");
        expect(badCborRes.findings.some(f => f.code === "DCC_SCHEMA_INVALID")).toBe(true);

        // 3. Zero-duplication preserved Canonical DCC-XML XMLDSig inside Tag 55799 mCBOR-DCC
        const canonicalSignedXml = await unsignedCert.signToXmlString({ signingKey: edKey });
        const preservedXmlMcbor = DigitalCalibrationCertificate.parse(canonicalSignedXml).toMcborBytes();
        const preservedOk = await verifyDigitalCalibrationCertificate(preservedXmlMcbor, { trustedKeys: [edKey] }, { meterId: "EV-INLET-REF-4401" });
        expect(preservedOk.status).toBe("verified");
        expect(preservedOk.trusted).toBe(true);

        const preservedUntrusted = await verifyDigitalCalibrationCertificate(preservedXmlMcbor, { trustedKeys: [foreignKey] });
        expect(preservedUntrusted.status).toBe("untrusted-signer");
        expect(preservedUntrusted.findings.some(f => f.code === "DCC_UNTRUSTED_SIGNER")).toBe(true);

        const preservedPolicyFail = await verifyDigitalCalibrationCertificate(preservedXmlMcbor, {
            trustedKeys: [edKey],
            signaturePolicy: DCCSignaturePolicy.RequirePostQuantum
        });
        expect(preservedPolicyFail.status).toBe("signature-invalid");
        expect(preservedPolicyFail.findings.some(f => f.code === "DCC_SIGNATURE_POLICY_UNSATISFIED")).toBe(true);

        // 4. End-to-end Chargy companion .mcbor import + VerificationReport v5 + VEP policy snapshot replay
        const hpcParsed = DigitalCalibrationCertificate.parse(readFixtureText("hpc-connector-degradation/hpc-station-cable-dcc.xml"));
        const hpcUnsigned = new DigitalCalibrationCertificate({
            schemaVersion: hpcParsed.schemaVersion,
            administrativeData: hpcParsed.administrativeData,
            measurementResults: hpcParsed.measurementResults
        });
        const hpcMcbor = await hpcUnsigned.signToMcborBytes({ signingKey: edKey });
        const hpcSessionObj = JSON.parse(readFixtureText("hpc-connector-degradation/session.json")) as {
            chargingStations: { energyMeters: { dccHash?: string }[] }[];
        };
        const hpcMeter = hpcSessionObj.chargingStations[0]?.energyMeters[0];
        if (hpcMeter !== undefined) {
            // Omit dccHash on one run to exercise serial-number discovery via tryParseAnyDCC on binary mCBOR-DCC,
            // and test snapshotDCCTrustPolicy("mcbor-hex:...") round-trip through VEP replay!
            delete hpcMeter.dccHash;
        }
        const hpcSessionBytes = new TextEncoder().encode(JSON.stringify(hpcSessionObj));
        const hpcPolicy: IDCCTrustPolicy = {
            trustedKeys: [{
                keyId: "ed25519-mcbor",
                algorithm: DCCSignatureAlgorithm.Ed25519,
                spkiHex: bytesToHex(edKey.exportSubjectPublicKeyInfo())
            }],
            certificates: [{ name: "hpc-station-cable.mcbor", xml: hpcMcbor }]
        };
        const snapPolicy = snapshotDCCTrustPolicy(hpcPolicy);
        expect(snapPolicy.certificates?.[0]?.xml.startsWith("mcbor-hex:")).toBe(true);
        expect(isDigitalCalibrationCertificate(snapPolicy.certificates?.[0]?.xml ?? "")).toBe(true);
        expect(snapshotDCCTrustPolicy(snapPolicy)).toEqual(snapPolicy);

        // Companion .mcbor file directly in Chargy.DetectAndConvertContentFormat + standalone .mcbor handling
        const chargy = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["en"] });
        const standaloneMcbor = await chargy.DetectAndConvertContentFormat([
            { name: "hpc-station-cable.mcbor", type: "application/vnd.ptb.dcc+cbor", data: hpcMcbor }
        ]);
        expect(IsAChargeTransparencyRecord(standaloneMcbor)).toBe(false);

        const importedWithCompanionMcbor = await chargy.DetectAndConvertContentFormat(
            [
                { name: "session.json", type: "application/json", data: hpcSessionBytes },
                { name: "hpc-station-cable.mcbor", type: "application/vnd.ptb.dcc+cbor", data: hpcMcbor }
            ],
            undefined,
            { trustedKeys: hpcPolicy.trustedKeys }
        );
        expect(IsAChargeTransparencyRecord(importedWithCompanionMcbor)).toBe(true);
        if (IsAChargeTransparencyRecord(importedWithCompanionMcbor)) {
            expect(importedWithCompanionMcbor.chargingSessions?.[0]?.evVerificationResult?.dccVerification?.connectorCheck?.status).toBe("degraded");
        }

        const signingKey = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(11), { algorithm: CoseAlgorithms.ES256 });
        const vepBytes = await createVerificationEvidencePackage(
            [{ name: "session.json", type: "application/json", data: hpcSessionBytes }],
            { verification: { dccTrust: hpcPolicy }, signing: { manifestKey: signingKey, reportKey: signingKey } }
        );
        const trust = { trustedManifestSigner: signingKey.publicKey(), trustedReportSigner: signingKey.publicKey() };
        const opened = decodeVerificationEvidencePackage(vepBytes, trust);
        expect(opened.report["@context"]).toBe(verificationReportContextV6);
        expect(opened.report.sessions[0]?.dccVerification?.meters[0]?.status).toBe("verified");
        expect(opened.report.sessions[0]?.dccVerification?.connectorCheck?.peakExcessHeatPowerWatts).toBe("864 W");
        expect((await reproduceEvidencePackage(vepBytes, {
            trust,
            approvedPolicySha256: evidencePolicySha256({ dccTrust: hpcPolicy })
        })).reproduced).toBe(true);
    });

    it("evaluates declared and companion DCCs without laboratory keys (C1-C7): separates binding/schema/signature/signer, populates unauthenticated contents, detects notCheckable signatures, exposes station declaredMeters, and preserves archived v4 replay", async () => {
        const balancePolicy: IEnergyBalancePolicy = {
            tolerance: "1.2 kWh",
            coverageFactor: "2",
            unlistedCorrelations: "independent"
        };
        const sessionText = readFixtureText("dc-overbilling-60kwh/session.json");
        const sessionBytes = readFixtureBytes("dc-overbilling-60kwh/session.json");
        const stationDccXml = readFixtureText("dc-overbilling-60kwh/station-meter-dcc.xml");
        const stationDccBytes = readFixtureBytes("dc-overbilling-60kwh/station-meter-dcc.xml");
        const evDccBytes = readFixtureBytes("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml");
        const ctrObj = JSON.parse(sessionText) as IChargeTransparencyRecord;
        const evPublicKeys = collectDocumentPublicKeys(ctrObj);

        // C1 + C2 + C3 + C4 + C5 + C6: Import with NO dccTrust at all -> Core evaluates declared & companion DCCs under empty trust policy
        const chargyNoTrust = createTestChargy(Chargy, {
            i18n: coreI18n,
            uiLanguages: ["en", "de"],
            validationRules: { chargingSession: { energyBalance: balancePolicy } },
            evPublicKeys
        });
        const importedNoTrust = await chargyNoTrust.DetectAndConvertContentFormat([
            { name: "session.json", type: "application/json", data: sessionBytes },
            { name: "station-meter-dcc.xml", type: "application/xml", data: stationDccBytes },
            { name: "ev-inlet-meter-dcc.xml", type: "application/xml", data: evDccBytes }
        ]);
        expect(IsAChargeTransparencyRecord(importedNoTrust)).toBe(true);
        if (!IsAChargeTransparencyRecord(importedNoTrust)) return;
        const noTrustSession = importedNoTrust.chargingSessions?.[0];
        expect(noTrustSession).toBeDefined();
        if (noTrustSession === undefined) return;

        // Station & EV declared DCCs are exposed even without dccTrust (C6)
        const dccNoTrust = noTrustSession.evVerificationResult?.dccVerification;
        expect(dccNoTrust?.status).toBe("not-evaluated");
        expect(dccNoTrust?.declaredMeters).toEqual([
            {
                role: "station",
                meterId: "DE-PTB-DC-2026-8801",
                dccHash: "sha256:" + computeDCCSha256(stationDccBytes),
                dccUrl: "https://dcc.open.charging.cloud/DE-DAKKS-DC-2026-8801.dcc.xml",
                hasInlineXml: false
            },
            {
                role: "vehicle",
                meterId: "EV-INLET-REF-4401",
                dccHash: "sha256:" + computeDCCSha256(evDccBytes),
                dccUrl: "https://dcc.open.charging.cloud/DE-PTB-EVREF-2026-4401.dcc.xml",
                hasInlineXml: false
            }
        ]);
        // Descriptive fields populated with contentBasis: "unauthenticated"; GUM balance stays notEvaluated (C5)
        expect(dccNoTrust?.stationMeters["DE-PTB-DC-2026-8801"]).toMatchObject({
            status: "untrusted-signer",
            trusted: false,
            binding: "match",
            schema: "valid",
            signature: "intact",
            signer: "noTrustAnchors",
            contentBasis: "unauthenticated",
            certificateId: "DE-DAKKS-DC-2026-8801",
            validUntilDate: "2028-06-15"
        });
        expect(dccNoTrust?.chargeBalance?.budget.decision).toBe("notEvaluated");
        expect(noTrustSession.evVerificationResult?.reconciliationResult?.charge?.dccBalance?.budget.decision).toBe("notEvaluated");

        expect(dccNoTrust).toBeDefined();
        if (dccNoTrust === undefined) return;
        const noTrustSummary = buildDCCSessionDetailSummary(dccNoTrust);
        expect(noTrustSummary.status).toBe("not-evaluated");
        expect(noTrustSummary.declaredMeters).toHaveLength(2);
        expect(noTrustSummary.meters[0]).toMatchObject({
            binding: "match",
            schema: "valid",
            signature: "intact",
            signer: "noTrustAnchors",
            contentBasis: "unauthenticated",
            certificateId: "DE-DAKKS-DC-2026-8801"
        });

        // C4: Foreign key (unknown signer) yields warning status, while tampered XML under empty trust anchors yields invalid / error
        const foreignKey = await DCCKey.generateKey(DCCSignatureAlgorithm.Ed25519);
        const chargyForeign = createTestChargy(Chargy, {
            i18n: coreI18n,
            uiLanguages: ["en"],
            evPublicKeys,
            dccTrust: { trustedKeys: [foreignKey] }
        });
        const importedForeign = await chargyForeign.DetectAndConvertContentFormat([
            { name: "session.json", type: "application/json", data: sessionBytes },
            { name: "station-meter-dcc.xml", type: "application/xml", data: stationDccBytes },
            { name: "ev-inlet-meter-dcc.xml", type: "application/xml", data: evDccBytes }
        ]);
        expect(IsAChargeTransparencyRecord(importedForeign)).toBe(true);
        if (IsAChargeTransparencyRecord(importedForeign)) {
            expect(importedForeign.chargingSessions?.[0]?.evVerificationResult?.dccVerification?.status).toBe("warning");
            expect(importedForeign.chargingSessions?.[0]?.evVerificationResult?.dccVerification?.stationMeters["DE-PTB-DC-2026-8801"]?.signer).toBe("unknown");
        }

        const tamperedNoAnchors = await verifyDigitalCalibrationCertificate(
            stationDccXml.replace("0.18", "0.01"),
            { trustedKeys: [] }
        );
        expect(tamperedNoAnchors.status).toBe("signature-invalid");
        expect(tamperedNoAnchors.signature).toBe("invalid");
        expect(tamperedNoAnchors.signer).toBe("noTrustAnchors");
        expect(tamperedNoAnchors.contentBasis).toBe("unauthenticated");
        expect(tamperedNoAnchors.findings.find(f => f.code === "DCC_SIGNATURE_INVALID")?.severity).toBe("error");

        // C3: Unauthenticated secondary checks (expired + wrong device) still run & report informational findings without marking trusted
        const unauthExpiredWrongDevice = await verifyDigitalCalibrationCertificate(
            stationDccXml,
            { trustedKeys: [] },
            {
                meterId: "WRONG-METER-000",
                sessionInterval: { begin: "2030-01-01T10:00:00.000Z", end: "2030-01-01T11:00:00.000Z" }
            }
        );
        expect(unauthExpiredWrongDevice.trusted).toBe(false);
        expect(unauthExpiredWrongDevice.status).toBe("untrusted-signer");
        expect(unauthExpiredWrongDevice.contentBasis).toBe("unauthenticated");
        expect(unauthExpiredWrongDevice.findings.find(f => f.code === "DCC_EXPIRED")?.severity).toBe("informational");
        expect(unauthExpiredWrongDevice.findings.find(f => f.code === "DCC_DEVICE_MISMATCH")?.severity).toBe("informational");

        // C2 / Section 6 Q2: XMLDSig without <KeyInfo> and mCBOR-DCC signed with includeSpki: false -> signature: "notCheckable"
        const xmlWithoutKeyInfo = stationDccXml.replace(/<KeyInfo>[\s\S]*?<\/KeyInfo>/, "");
        const xmlNotCheckable = await verifyDigitalCalibrationCertificate(xmlWithoutKeyInfo, { trustedKeys: [] });
        expect(xmlNotCheckable.schema).toBe("valid");
        expect(xmlNotCheckable.signature).toBe("notCheckable");
        expect(xmlNotCheckable.signer).toBe("noTrustAnchors");
        expect(xmlNotCheckable.contentBasis).toBe("unauthenticated");
        expect(xmlNotCheckable.certificateId).toBe("DE-DAKKS-DC-2026-8801");
        expect(xmlNotCheckable.findings.find(f => f.code === "DCC_NO_TRUST_ANCHORS")?.severity).toBe("informational");

        const parsedEv = DigitalCalibrationCertificate.parse(readFixtureText("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml"));
        const unsignedEv = new DigitalCalibrationCertificate({
            schemaVersion: parsedEv.schemaVersion,
            administrativeData: parsedEv.administrativeData,
            measurementResults: parsedEv.measurementResults
        });
        const mcborKey = await DCCKey.generateKey(DCCSignatureAlgorithm.Ed25519);
        const mcborNoSpki = await DCCMcborSignature.sign(unsignedEv.toMcborBytes(), { signingKey: mcborKey, includeSpki: false });
        const mcborNotCheckable = await verifyDigitalCalibrationCertificate(mcborNoSpki, { trustedKeys: [] });
        expect(mcborNotCheckable.schema).toBe("valid");
        expect(mcborNotCheckable.signature).toBe("notCheckable");
        expect(mcborNotCheckable.signer).toBe("noTrustAnchors");
        expect(mcborNotCheckable.contentBasis).toBe("unauthenticated");
        expect(mcborNotCheckable.certificateId).toBe("DE-PTB-EVREF-2026-4401");

        // C6: Station-only session (no EV measurements, no dccTrust) still exposes station declaredMeters & keeps dimensions.ev === "not-evaluated"
        const hpcCtr = JSON.parse(readFixtureText("hpc-connector-degradation/session.json")) as IChargeTransparencyRecord;
        const hpcStationOnly = structuredClone(hpcCtr);
        if (hpcStationOnly.chargingSessions?.[0] !== undefined) {
            delete hpcStationOnly.chargingSessions[0].evMeasurements;
            delete hpcStationOnly.chargingSessions[0].evReconciliation;
        }
        const hpcStationOnlySession = hpcStationOnly.chargingSessions?.[0];
        expect(hpcStationOnlySession).toBeDefined();
        if (hpcStationOnlySession === undefined) return;
        expect(collectSessionDeclaredDCCs(hpcStationOnlySession, hpcStationOnly)).toEqual([{
            role: "station",
            meterId: "DE-HPC-METER-9902",
            dccHash: "sha256:" + computeDCCSha256(readFixtureBytes("hpc-connector-degradation/hpc-station-cable-dcc.xml")),
            dccUrl: null,
            hasInlineXml: false
        }]);
        const stationOnlyChargy = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["en"] });
        const stationOnlyImported = await stationOnlyChargy.DetectAndConvertContentFormat([
            { name: "hpc-station-only.json", type: "application/json", data: new TextEncoder().encode(JSON.stringify(hpcStationOnly)) },
            { name: "hpc-station-cable-dcc.xml", type: "application/xml", data: readFixtureBytes("hpc-connector-degradation/hpc-station-cable-dcc.xml") }
        ]);
        expect(IsAChargeTransparencyRecord(stationOnlyImported)).toBe(true);
        if (IsAChargeTransparencyRecord(stationOnlyImported)) {
            const stOnlySess = stationOnlyImported.chargingSessions?.[0];
            expect(stOnlySess?.verificationResult?.dimensions?.ev).toBe("not-evaluated");
            expect(stOnlySess?.evVerificationResult?.dccVerification?.status).toBe("not-evaluated");
            expect(stOnlySess?.evVerificationResult?.dccVerification?.declaredMeters).toHaveLength(1);
            expect(stOnlySess?.evVerificationResult?.dccVerification?.stationMeters["DE-HPC-METER-9902"]?.cableResistance?.displayText).toBe("(1.1 ±0.05) mΩ, k=2");
            expect(stOnlySess?.evVerificationResult?.dccVerification?.connectorCheck).toBeUndefined();
        }

        // Explicit opt-out via dccTrust = null still allows a host to disable automatic C1 evaluation while collectSessionDeclaredDCCs works independently
        const optOutChargy = createTestChargy(Chargy, { i18n: coreI18n, uiLanguages: ["en"], dccTrust: null });
        const optOutImported = await optOutChargy.DetectAndConvertContentFormat([
            { name: "hpc-station-only.json", type: "application/json", data: new TextEncoder().encode(JSON.stringify(hpcStationOnly)) }
        ]);
        expect(IsAChargeTransparencyRecord(optOutImported)).toBe(true);
        if (IsAChargeTransparencyRecord(optOutImported)) {
            const optOutSession = optOutImported.chargingSessions?.[0];
            expect(optOutSession).toBeDefined();
            expect(optOutSession?.evVerificationResult?.dccVerification).toBeUndefined();
            if (optOutSession !== undefined) {
                expect(collectSessionDeclaredDCCs(optOutSession, optOutImported)).toHaveLength(1);
            }
        }

        // C7: Archived v4 report on a session WITH declared DCCs replays byte-for-byte without auto-upgrading to v6!
        const v6NoTrust = await createVerificationReport(
            [{ name: "session.json", type: "application/json", data: sessionBytes }],
            { validationRules: { chargingSession: { energyBalance: balancePolicy } }, evPublicKeys }
        );
        expect(v6NoTrust["@context"]).toBe(verificationReportContextV6);
        // Simulate an archived v4 report created by Core 0.26.0 on the exact same session.json without dccTrust
        const archivedV4Raw = JSON.parse(serializeVerificationReport(v6NoTrust)) as {
            "@context": string;
            policy: { dccTrustSha256?: string };
            policySha256: string;
            sessions: {
                dccVerification?: unknown;
                evFindingCodes: string[];
                dimensions: { ev: string };
            }[];
        };
        archivedV4Raw["@context"] = verificationReportContextV4;
        delete archivedV4Raw.policy.dccTrustSha256;
        // Compute authentic archived v4 policy digest & non-DCC EV dimension via a clean session copy
        const cleanSession = structuredClone(ctrObj);
        delete cleanSession.chargingStations?.[0]?.energyMeters?.[0]?.dccHash;
        delete cleanSession.chargingStations?.[0]?.energyMeters?.[0]?.dccUrl;
        delete cleanSession.electricVehicles?.[0]?.energyMeters?.[0]?.dccHash;
        delete cleanSession.electricVehicles?.[0]?.energyMeters?.[0]?.dccUrl;
        const cleanV4 = await createVerificationReport(
            [{ name: "clean.json", type: "application/json", data: new TextEncoder().encode(JSON.stringify(cleanSession)) }],
            { validationRules: { chargingSession: { energyBalance: balancePolicy } }, evPublicKeys }
        );
        expect(cleanV4["@context"]).toBe(verificationReportContextV4);
        archivedV4Raw.policySha256 = cleanV4.policySha256;
        if (archivedV4Raw.sessions[0] !== undefined && cleanV4.sessions[0] !== undefined) {
            delete archivedV4Raw.sessions[0].dccVerification;
            archivedV4Raw.sessions[0].evFindingCodes = [...cleanV4.sessions[0].evFindingCodes];
            archivedV4Raw.sessions[0].dimensions.ev = cleanV4.sessions[0].dimensions.ev;
        }
        const archivedV4 = parseVerificationReport(JSON.stringify(archivedV4Raw));
        expect(archivedV4["@context"]).toBe(verificationReportContextV4);
        expect(await reproduceVerificationReport(
            archivedV4,
            [{ name: "session.json", type: "application/json", data: sessionBytes }],
            { validationRules: { chargingSession: { energyBalance: balancePolicy } }, evPublicKeys }
        )).toBe(true);
    });

    it("reports a declared certificate that was not supplied as missing, with fixed placeholders and the declared digest in declaredMeters", async () => {
        const report = await createVerificationReport(
            [{ name: "session.json", type: "application/json", data: readFixtureBytes("dc-overbilling-60kwh/session.json") }]
        );
        expect(report["@context"]).toBe(verificationReportContextV6);
        const dcc = report.sessions[0]?.dccVerification;

        // The record declares a digest for both meters. That is where a reader finds it.
        expect(dcc?.declaredMeters?.map(({ meterId, dccHash }) => ({ meterId, dccHash }))).toEqual([
            { meterId: "DE-PTB-DC-2026-8801", dccHash: "sha256:" + computeDCCSha256(readFixtureBytes("dc-overbilling-60kwh/station-meter-dcc.xml")) },
            { meterId: "EV-INLET-REF-4401",   dccHash: "sha256:" + computeDCCSha256(readFixtureBytes("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml")) }
        ]);

        // Without a document there is nothing to answer for. The values are frozen with v6 and
        // v7: another one would make archived reports irreproducible and break older decoders.
        expect(dcc?.meters).toHaveLength(2);
        for (const meter of dcc?.meters ?? []) {
            expect(meter).toMatchObject({
                status: "missing-certificate", trusted: false, contentBasis: "unauthenticated", sha256: null,
                binding: "undeclared", schema: "invalid", signature: "notCheckable",
                signatureAlgorithms: [], uncertaintyConsistent: true
            });
            expect(meter.findingCodes).toContain("DCC_CERTIFICATE_MISSING");
        }

        // The decision log names the missing certificate, not one of the placeholders.
        const decisions = createVerificationDecisionLog(report).decisions.filter(({ ruleId }) => ruleId === "DCC.Certificate");
        expect(decisions.map(({ result }) => result)).toEqual(["missing-certificate", "missing-certificate"]);
    });

});
