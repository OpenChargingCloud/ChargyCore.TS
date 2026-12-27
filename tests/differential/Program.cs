// Test-only adapter for ChargyCore.NET. No expected findings enter the fresh verification.
using System.Globalization;
using System.Text;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using cloud.charging.open.chargy;
using cloud.charging.open.chargy.Audit;
using cloud.charging.open.chargy.EV;
using Input = cloud.charging.open.chargy.FileInfo;

CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
Console.InputEncoding = Console.OutputEncoding = new UTF8Encoding(false);
var request = ChargyLib.ParseJSONWithoutDuplicateKeys(Console.In.ReadToEnd());
if (args is ["--read"])
{
    // A separate process receives the TS wire encodings only after fresh results have returned.
    foreach (var encoded in request["reports"]!)
    {
        var json = Encoding.UTF8.GetBytes((string)encoded["reportJson"]!);
        var report = VerificationReport.Read(json);
        var binary = VerificationReport.FromMcbor(Convert.FromHexString((string)encoded["mcborHex"]!));
        if (!report.Serialize().SequenceEqual(json) || !binary.Serialize().SequenceEqual(json) ||
            !VerificationDecisionLog.Verify(report, Encoding.UTF8.GetBytes((string)encoded["decisionLogJson"]!)))
            throw new InvalidDataException("Peer wire check failed");
    }
    Console.Write(request["reports"]!.Count());
    return;
}
var results = new List<object>();
foreach (var vector in request["vectors"]!)
{
    var id = (string)vector["id"]!;
    try
    {
        var version = (int)vector["reportVersion"]!;
        var files = vector["inputs"]!.Select(f =>
            new Input((string)f["name"]!, Convert.FromHexString((string)f["hex"]!))).ToArray();
        var options = vector["options"]!;
        var at = (string?)options["createdAt"];
        var rules = options["validationRules"] as JObject;
        var balance = rules?["chargingSession"]?["energyBalance"]?.ToObject<BalancePolicy>();
        var report =
            version is 6 or 7 ? await VerificationReport.CreateCalibrated(files, (JObject)options) :
            await VerificationReport.Create(files,
            rules is null ? ValidationRules.Default : ValidationRules.Parse(rules),
            at is null ? null : DateTimeOffset.Parse(at), balance, Trust(options["meterKeyTrust"] as JObject));
        if (!report.IsFresh || report.Version != version) throw new InvalidDataException("Unexpected report profile");
        results.Add(new {
            id, reportJson = Encoding.UTF8.GetString(report.Serialize()),
            mcborHex = Convert.ToHexStringLower(report.ToMcbor()),
            decisionLogJson = Encoding.UTF8.GetString(VerificationDecisionLog.Create(report))
        });
    }
    catch (Exception error) { results.Add(new { id, error = error.Message }); }
}

var replay = request["replay"]!;
var archive = Convert.FromBase64String((string)replay["archive"]!);
var manifestKey = Convert.FromHexString((string)replay["manifestKey"]!);
var reportKey = Convert.FromHexString((string)replay["reportKey"]!);
var trust = new EvidencePackageTrust(manifestKey, reportKey);
var policy = new EvidenceReplayOptions { ApprovedPolicySha256 = (string)replay["policy"]! };
var opened = VerificationEvidencePackage.Open(archive, trust);
if (opened.ManifestSignature != "verified" || opened.ReportSignature != "verified" ||
    (string?)opened.Application?["application"]?["name"] != "Chargy differential fixture")
    throw new InvalidDataException("Missing authenticated VEP application metadata");
var check = await VerificationEvidencePackage.Reproduce(archive, trust, policy);
if (!check.FindingsMatch || !check.PolicyMatches || check.ReportMatches ||
    check.OriginalReport.Sha256 != (string)replay["reportSha256"]!)
    throw new InvalidDataException("Signed cross-producer VEP replay failed");
await MustReject(trust with { ManifestKey = reportKey }, policy);
await MustReject(trust with { ReportKey = manifestKey }, policy);
await MustReject(trust, policy with { ApprovedPolicySha256 = new string('0', 64) });
Console.Write(JsonConvert.SerializeObject(new { results, replay = new {
    original = check.OriginalReport.Sha256, actual = check.ActualReport.Sha256,
    check.PolicyMatches, check.FindingsMatch, check.ReportMatches, opened.ManifestSignature, opened.ReportSignature,
    application = opened.Application["application"]!["name"], rejected = new[] { "manifestKey", "reportKey", "policy" }
}}));

async Task MustReject(EvidencePackageTrust keys, EvidenceReplayOptions options)
{
    try { await VerificationEvidencePackage.Reproduce(archive, keys, options); }
    catch (InvalidDataException) { return; }
    throw new InvalidDataException("Replay accepted an incorrect trust pin");
}

static MeterTrustPolicy? Trust(JObject? policy)
{
    if (policy is null) return null;
    if (policy["poiTrust"] is not JObject pins) return MeterTrustPolicy.FromJSON(policy);
    if ((string?)policy["association"] != "historical-attestation") throw new InvalidDataException("Association");
    return MeterTrustPolicy.HistoricalWWCP(pins, DateTimeOffset.FromUnixTimeMilliseconds((long)policy["evaluatedAt"]!));
}
