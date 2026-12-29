/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of CSMS <https://github.com/OpenChargingCloud/CSMS>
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

#region Usings

using System.Text;
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.chargy;
using cloud.charging.open.chargy.Formats.OCMF;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.WebPayments;

using OCPPv1_6 = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv2_1 = cloud.charging.open.protocols.OCPPv2_1;

using ChargyOperator = cloud.charging.open.chargy.ChargingStationOperator;
using ChargyPool     = cloud.charging.open.chargy.ChargingPool;
using ChargyStation  = cloud.charging.open.chargy.ChargingStation;
using ChargyAddress  = cloud.charging.open.chargy.Address;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// What a charge paid for on the page is to be checked by: the document its
    /// meter signed - OCMF, as the station sent it with the end of the
    /// transaction - and the transparency record of Chargy made of it (phase 4
    /// of docs/WebPayment-Concept.md in CSMSCLI).
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Two formats, on purpose.</b> OCMF is what meters sign and what most
    /// transparency software reads; it says what was measured and by whom, and
    /// little else. The transparency record of Chargy carries the same signed
    /// document and what OCMF has no place for: the operator, the location with
    /// its address, the station and its EVSE, the tariff the charge was paid at,
    /// and what each part of it cost. The receipt offers both.
    /// </para>
    /// <para>
    /// <b>Checked here, decided there.</b> The CSMS checks the signature with
    /// ChargyCore and says on the receipt what it found - signed and valid, not
    /// valid, no public key, or nothing signed at all. Whoever doubts it checks
    /// the files for themselves: that is what they are for. A charge without a
    /// signed document is said to be one; the receipt does not hide it.
    /// </para>
    /// <para>
    /// <b>The key.</b> OCPP 2.1 sends the public key of the meter with the
    /// signed value. OCPP 1.6 sends it as the OCA paper "Signed Meter Values in
    /// OCPP" (v1.0, 2025-02-10) has it: the value of the format SignedData is
    /// the SignedMeterValueType of OCPP 2.x as JSON, its publicKey
    /// "oca:base16:asn1:..." in base64 - taken in OCPP 2.1 as well, and a
    /// plain OCMF document as before. For a document sent without a key the
    /// station is asked for it before the charge is settled - see
    /// CSMS.MeterKeys.cs. One it cannot say is checked without -
    /// "PublicKeyNotFound", which the transparency software settles with the
    /// key on the meter's label.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region (private static) KeepSigned(Charge, MeterValues)

        /// <summary>
        /// The signed document of the meter, where a TransactionEvent of OCPP
        /// 2.1 carries one - with its public key, where it was sent. The last
        /// one sent is the one kept: a meter that signs the session as a whole
        /// signs it at its end. Called under the lock.
        /// </summary>
        private static void KeepSigned(WebPaymentSession                  Session,
                                       IEnumerable<OCPPv2_1.MeterValue>?  MeterValues)
        {
            if (SignedOf(MeterValues) is (String document, var key))
            {
                Session.SignedMeterData = document;
                if (key is not null) Session.MeterPublicKey = key;
            }
        }

        /// <summary>
        /// The signed document of the meter of a transaction started with a
        /// charging ticket or a card, as of a charge paid for on the page.
        /// </summary>
        private static void KeepSigned(RoamingCharges.RoamingCharge       Charge,
                                       IEnumerable<OCPPv2_1.MeterValue>?  MeterValues)
        {
            if (SignedOf(MeterValues) is (String document, var key))
            {
                Charge.SignedMeterData = document;
                if (key is not null) Charge.MeterPublicKey = key;
            }
        }

        /// <summary>
        /// The signed document of the meter, where the transaction data of a
        /// StopTransaction of OCPP 1.6 carries one: a sampled value of the
        /// format SignedData. Called under the lock.
        /// </summary>
        private static void KeepSigned(WebPaymentSession                  Session,
                                       IEnumerable<OCPPv1_6.MeterValue>?  MeterValues)
        {
            if (SignedOf(MeterValues) is (String document, var key))
            {
                Session.SignedMeterData = document;
                if (key is not null) Session.MeterPublicKey = key;
            }
        }

        /// <summary>
        /// The signed document of the meter of a transaction of OCPP 1.6
        /// started with a charging ticket or a card.
        /// </summary>
        private static void KeepSigned(RoamingCharges.RoamingCharge       Charge,
                                       IEnumerable<OCPPv1_6.MeterValue>?  MeterValues)
        {
            if (SignedOf(MeterValues) is (String document, var key))
            {
                Charge.SignedMeterData = document;
                if (key is not null) Charge.MeterPublicKey = key;
            }
        }

        /// <summary>
        /// The last signed document of OCPP 2.1 meter values, with its public
        /// key, where one was sent.
        /// </summary>
        private static (String Document, String? PublicKey)? SignedOf(IEnumerable<OCPPv2_1.MeterValue>? MeterValues)
        {

            (String, String?)? last = null;

            foreach (var signed in (MeterValues ?? []).SelectMany(meterValue => meterValue.SampledValues).
                                                       Select    (sampled    => sampled.SignedMeterValue).
                                                       OfType<OCPPv2_1.SignedMeterValue>())
            {
                if (OCMFOf(signed.SignedMeterData) is String document)
                    last = (document, MeterKeyOf(signed.PublicKey) ?? last?.Item2);
            }

            return last;

        }

        /// <summary>
        /// The last signed document of OCPP 1.6 meter values, with its public
        /// key, where one was sent: the SignedMeterValueType of OCPP 2.x as
        /// JSON, after the OCA paper, or a plain OCMF document.
        /// </summary>
        private static (String Document, String? PublicKey)? SignedOf(IEnumerable<OCPPv1_6.MeterValue>? MeterValues)
        {

            (String, String?)? last = null;

            foreach (var sampled in (MeterValues ?? []).SelectMany(meterValue => meterValue.SampledValues).
                                                        Where     (sampled    => sampled.Format == OCPPv1_6.ValueFormats.SignedData))
            {

                if (OCPPv1_6.SignedMeterValue.TryParseValue(sampled.Value, out var signed) && signed is not null)
                {
                    if (OCMFOf(signed.SignedMeterData) is String document)
                        last = (document, MeterKeyOf(signed.PublicKey) ?? last?.Item2);
                }

                else if (OCMFOf(sampled.Value) is String document)
                    last = (document, last?.Item2);

            }

            return last;

        }

        /// <summary>
        /// The public key of a meter as hex, as ChargyCore takes it: of the form
        /// of the OCA paper - "oca:base16:asn1:..." in base64 -, or as it was
        /// sent; null for none.
        /// </summary>
        internal static String? MeterKeyOf(String? PublicKey)

            => String.IsNullOrWhiteSpace(PublicKey)
                   ? null
                   : OCPPv1_6.OCAPublicKey.TryDecode(PublicKey.Trim(), out var hex) && hex is not null
                         ? hex
                         : PublicKey.Trim();

        #endregion

        #region (internal static) OCMFOf(Data)

        /// <summary>
        /// An OCMF document out of signed meter data: as it stands, or encoded
        /// in base64 - OCPP 2.1 says it is, and stations send it either way -,
        /// and null where it holds none.
        /// </summary>
        internal static String? OCMFOf(String? Data)
        {

            if (String.IsNullOrWhiteSpace(Data))
                return null;

            var start = Data.IndexOf("OCMF|", StringComparison.Ordinal);

            if (start >= 0)
                return Data[start..].Trim();

            try
            {

                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(Data.Trim()));

                start = decoded.IndexOf("OCMF|", StringComparison.Ordinal);

                return start >= 0
                           ? decoded[start..].Trim()
                           : null;

            }
            catch (FormatException)
            {
                return null;
            }

        }

        #endregion

        #region (internal static) Checked(Document, PublicKey)

        /// <summary>
        /// What ChargyCore makes of a signed document and the key sent with it:
        /// the transparency record, where it could read one, and its verdict -
        /// ValidSignature where every value of it verified, else the first
        /// that did not, in the words of ChargyCore.
        /// </summary>
        internal static (ChargeTransparencyRecord? Record, String Verification) Checked(String   Document,
                                                                                         String?  PublicKey)
        {

            try
            {

                var key      = String.IsNullOrWhiteSpace(PublicKey) ? null : PublicKey.Trim();
                var encoding = key is null                       ? null
                             : Regex.IsMatch(key, "^[0-9a-fA-F]+$") ? "hex"
                             :                                    "base64";

                var parsed   = new OCMFFormat(I18NDictionary.Default()).TryParse([ Document ], key, encoding, null);

                if (parsed is ChargeTransparencyRecord record)
                {

                    var results = record.ChargingSessions.
                                         SelectMany(session     => session.Measurements).
                                         SelectMany(measurement => measurement.Values).
                                         Select    (value       => value.Result?.Status).
                                         ToArray();

                    var verdict = results.Length == 0
                                      ? nameof(VerificationResult.Unvalidated)
                                      : results.All(status => status == VerificationResult.ValidSignature)
                                            ? nameof(VerificationResult.ValidSignature)
                                            : (results.First(status => status != VerificationResult.ValidSignature)?.ToString() ?? nameof(VerificationResult.Unvalidated));

                    return (record, verdict);

                }

                if (parsed is SessionCryptoResult refused)
                    return (null, refused.Status.ToString());

                return (null, nameof(SessionVerificationResult.UnknownSessionFormat));

            }
            catch (Exception e)
            {
                return (null, "Unreadable: " + e.Message);
            }

        }

        #endregion

        #region (internal static) PayloadOf(Document)

        /// <summary>
        /// The payload of an OCMF document, "OCMF|{payload}|{signature}": read
        /// by the depth of its braces, not split at the bars - the tariff
        /// text of a charge whose tariff changed (OCMF "TT") holds the tariffs
        /// of its periods, separated by a bar. Null where there is none.
        /// </summary>
        internal static String? PayloadOf(String Document)
        {

            var start = Document.IndexOf('{');

            if (start < 0)
                return null;

            var depth     = 0;
            var inString  = false;

            for (var i = start; i < Document.Length; i++)
            {

                var c = Document[i];

                if (inString)
                {
                    if      (c == '\\') i++;
                    else if (c == '"')  inString = false;
                    continue;
                }

                switch (c)
                {
                    case '"': inString = true; break;
                    case '{': depth++;         break;
                    case '}':
                        if (--depth == 0)
                            return Document[start..(i + 1)];
                        break;
                }

            }

            return null;

        }

        #endregion

        #region (internal static) SignedReadingsOf(Document, PublicKey)

        /// <summary>
        /// The readings of a signed document whose signature verified, in Wh
        /// since its first one, and when they were taken - and which of them
        /// the meter took at a change of the tariff (OCMF "T"): what a
        /// settlement may cut the energy at. None where it did not verify.
        /// </summary>
        internal static IReadOnlyList<WebPayments.ChargeSample> SignedReadingsOf(String   Document,
                                                                                 String?  PublicKey)
        {

            if (Checked(Document, PublicKey).Verification != nameof(VerificationResult.ValidSignature))
                return [];

            try
            {

                if (PayloadOf(Document) is not String payload ||
                    JObject.Parse(payload)["RD"] is not JArray readings)
                    return [];

                var result    = new List<WebPayments.ChargeSample>();
                Decimal? first = null;

                foreach (var reading in readings.OfType<JObject>())
                {

                    if (MomentOf(reading["TM"]?.Value<String>()) is not DateTimeOffset at ||
                        reading["RV"]?.Type is not (JTokenType.Float or JTokenType.Integer))
                        continue;

                    var value  = reading["RV"]!.Value<Decimal>();
                    var wh     = (reading["RU"]?.Value<String>() ?? "kWh") switch {
                                     "Wh"  => value,
                                     _     => value * 1000m
                                 };

                    first ??= wh;

                    result.Add(new WebPayments.ChargeSample(at, wh - first.Value, null, Signed: true, AtAChange: reading["TX"]?.Value<String>() == "T"));

                }

                return result;

            }
            catch (Exception)
            {
                return [];
            }

        }

        /// <summary>
        /// When a reading of an OCMF document was taken: "2026-10-20T10:00:00,000+0000 S".
        /// </summary>
        internal static DateTimeOffset? MomentOf(String? Text)
        {

            if (Text is null || Text.Length < 28)
                return null;

            // An offset without a colon, which no format string of .NET reads.
            if (!DateTime.TryParseExact(Text[..23], "yyyy-MM-dd'T'HH:mm:ss','fff", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var local) ||
                Text[23] is not ('+' or '-')                                                                                                                                                       ||
                !Int32.TryParse(Text[24..26], out var hours)                                                                                                                                       ||
                !Int32.TryParse(Text[26..28], out var minutes))
                return null;

            return new DateTimeOffset(local, (Text[23] == '-' ? -1 : 1) * new TimeSpan(hours, minutes, 0));

        }

        #endregion

        #region (private) TransparencyJSON(Session)

        /// <summary>
        /// What the receipt says of the signed document of the charge, and
        /// where it is to be had: null where the station sent none.
        /// </summary>
        private static JObject? TransparencyJSON(WebPaymentSession Session)
        {

            if (Session.SignedMeterData is not String document)
                return null;

            var (record, verification) = Checked(document, Session.MeterPublicKey);

            return new JObject(
                       new JProperty("format",        "OCMF"),
                       new JProperty("verification",  verification),
                       new JProperty("publicKey",     Session.MeterPublicKey),
                       // GET api/sessions/{id}/receipt/{file}
                       new JProperty("files",         record is null
                                                          ? new JArray("ocmf")
                                                          : new JArray("ocmf", "chargy"))
                   );

        }

        #endregion

        #region (internal) ChargyRecordOf(Session)

        /// <summary>
        /// The transparency record of Chargy of a charge that ended: the signed
        /// document, as ChargyCore reads it, and what OCMF has no place for -
        /// the operator, the location, the station, its EVSE, the tariff and
        /// what the charge cost. Null where nothing was signed, or what was
        /// cannot be read.
        /// </summary>
        internal JObject? ChargyRecordOf(WebPaymentSession Session)
        {

            if (Session.SignedMeterData is not String document)
                return null;

            var (record, _) = Checked(document, Session.MeterPublicKey);

            if (record is null || record.ChargingSessions.Count == 0)
                return null;

            var json                 = record.ToJSON();
            var stationId            = NetworkingNode_Id.Parse(Session.Station);
            var (location, evse)     = WhereItStands(stationId, Session.EVSEId);
            var operatorId           = $"{PartyId.CountryCode}*{PartyId.PartyId}";
            var poolId               = location?.Id.ToString() ?? Session.Station;
            var evseId               = evse?.EVSEId?.ToString() ?? $"{Session.Station}-{Session.EVSEId}";

            json["@id"]              = Session.ReceiptNumber ?? Session.Id;
            json["description"]      = I18NString.Create(Languages.de, $"Quittung {Session.ReceiptNumber ?? Session.Id}").
                                                  Set   (Languages.en, $"Receipt {Session.ReceiptNumber ?? Session.Id}").
                                                  ToJSON();

            json["chargingStationOperators"] = new JArray(
                                                   new ChargyOperator(
                                                       operatorId,
                                                       Contact:        BusinessDetails.Website is not null
                                                                           ? new Contact(Web: BusinessDetails.Website.ToString())
                                                                           : null,
                                                       Support:        null,
                                                       Privacy:        null,
                                                       Name:           I18NString.Create(location?.Operator?.Name ?? BusinessDetails.Name),
                                                       ChargingPools:  [
                                                                           new ChargyPool(
                                                                               poolId,
                                                                               Description:       location?.Name is String name ? I18NString.Create(name) : null,
                                                                               Address:           location is null
                                                                                                      ? null
                                                                                                      : new ChargyAddress(Street:      location.Address,
                                                                                                                          PostalCode:  location.PostalCode,
                                                                                                                          City:        location.City,
                                                                                                                          Country:     location.Country.Alpha3Code),
                                                                               ChargingStations:  [
                                                                                                      new ChargyStation(
                                                                                                          Session.Station,
                                                                                                          ChargingPoolId:  poolId,
                                                                                                          EVSEIds:         [ evseId ]
                                                                                                      )
                                                                                                  ]
                                                                           )
                                                                       ]
                                                   ).ToJSON()
                                               );

            if (ChargyTariffOf(Session.TariffOCPI) is JObject tariff)
                json["chargingTariffs"] = new JArray(tariff);

            foreach (var session in (json["chargingSessions"] as JArray ?? []).OfType<JObject>())
            {

                session["chargingStationOperatorId"] = operatorId;
                session["chargingPoolId"]            = poolId;
                session["chargingStationId"]         = Session.Station;
                session["EVSEId"]                    = evseId;

                if (Session.TariffOCPI?["id"]?.Value<String>() is String tariffId)
                    session["tariffId"]              = tariffId;

                if (ChargyCostsOf(Session) is JObject costs)
                    session["totalCosts"]            = costs;

            }

            return json;

        }

        #endregion

        #region (private static) ChargyTariffOf(TariffOCPI)

        /// <summary>
        /// The tariff of OCPI 2.3.0 the charge was paid at, as Chargy writes a
        /// tariff - which is OCPI's, but for its names of the times it holds.
        /// </summary>
        private static JObject? ChargyTariffOf(JObject? TariffOCPI)
        {

            if (TariffOCPI?["id"]?.Value<String>() is not String id)
                return null;

            var tariff = new JObject(
                             new JProperty("@id",       id),
                             new JProperty("currency",  TariffOCPI["currency"]?.DeepClone())
                         );

            foreach (var (from, to) in new[] { ("country_code",    "country_code"),
                                               ("party_id",        "party_id"),
                                               ("tariff_alt_url",  "tariff_alt_url"),
                                               ("elements",        "elements"),
                                               ("start_date_time", "not_before"),
                                               ("end_date_time",   "not_after"),
                                               ("last_updated",    "last_updated") })
            {
                if (TariffOCPI[from] is JToken value)
                    tariff[to] = value.DeepClone();
            }

            return tariff;

        }

        #endregion

        #region (private static) ChargyCostsOf(Session)

        /// <summary>
        /// What the charge cost, gross, as Chargy writes it: the total, and by
        /// dimension what was charged and what it cost.
        /// </summary>
        private static JObject? ChargyCostsOf(WebPaymentSession Session)
        {

            if (Session.Cost is not Decimal total || Session.Currency is not String currency)
                return null;

            var lines = (Session.Settlement?["lines"] as JArray ?? []).OfType<JObject>().ToArray();

            Cost? CostOf(String Dimension)
            {

                var of = lines.Where(line => line.Value<String>("dimension") == Dimension).ToArray();

                return of.Length == 0
                           ? null
                           : new Cost(of.Sum(line => line.Value<Decimal?>("quantity") ?? 0),
                                      of[0].Value<String>("unit") ?? "",
                                      of.Sum(line => line.Value<Decimal?>("gross")    ?? 0));

            }

            var flat = lines.Where(line => line.Value<String>("dimension") == "FLAT").ToArray();

            return new ChargingCosts(
                       total,
                       currency,
                       Energy:  CostOf("ENERGY"),
                       Time:    CostOf("TIME"),
                       Idle:    CostOf("PARKING_TIME"),
                       Flat:    flat.Length > 0 ? new FlatCost(flat.Sum(line => line.Value<Decimal?>("gross") ?? 0)) : null
                   ).ToJSON();

        }

        #endregion

        #region WebPaymentReceiptFile(Id, Format, Caller)

        /// <summary>
        /// A file of the receipt of a charge that ended - "ocmf", the document
        /// its meter signed, or "chargy", the transparency record of Chargy -,
        /// on the same terms as the receipt: for whoever has the session id.
        /// A refusal where the receipt is refused, or the charge has no such
        /// file.
        /// </summary>
        public (WebPaymentAnswer? Refusal, WebPaymentFile? File) WebPaymentReceiptFile(String?  Id,
                                                                                       String?  Format,
                                                                                       String   Caller)
        {

            if (ReceiptRefused(Id, Caller, out var session) is WebPaymentAnswer refused)
                return (refused, null);

            var name = FileNameOf(session!);

            if (Format == "ocmf" && session!.SignedMeterData is String document)
                return (null, new WebPaymentFile(
                                  false,
                                  $"{name}.ocmf.txt",
                                  document
                              ));

            if (Format == "chargy" && ChargyRecordOf(session!) is JObject record)
                return (null, new WebPaymentFile(
                                  true,
                                  $"{name}.chargy",
                                  record.ToString(Newtonsoft.Json.Formatting.Indented)
                              ));

            return (WebPaymentAnswer.Refused(WebPaymentReasons.Gone), null);

        }

        #endregion

        #region (private static) FileNameOf(Session)

        /// <summary>
        /// The name the files of a receipt are saved under: its number, in
        /// letters, digits, '-' and '_' only.
        /// </summary>
        private static String FileNameOf(WebPaymentSession Session)
        {

            var name = Regex.Replace(Session.ReceiptNumber ?? Session.Id, "[^A-Za-z0-9_-]", "_");

            return "receipt-" + (name.Length > 64 ? name[..64] : name);

        }

        #endregion

    }


    /// <summary>
    /// A file of a receipt, to be saved: what it is, its name, and itself.
    /// </summary>
    /// <param name="IsJSON">Whether it is JSON - or text.</param>
    /// <param name="FileName">The name it is saved under.</param>
    /// <param name="Content">The file.</param>
    public sealed record WebPaymentFile(Boolean  IsJSON,
                                        String   FileName,
                                        String   Content);

}
