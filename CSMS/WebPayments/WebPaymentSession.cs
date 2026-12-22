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

using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using Newtonsoft.Json.Linq;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// Where a payment session stands - see section 5 of
    /// docs/WebPayment-Concept.md in CSMSCLI.
    /// </summary>
    public enum WebPaymentState
    {

        /// <summary>A good code opened the page: price shown, nothing paid.</summary>
        Checked,

        /// <summary>Sent to the payment provider; the station keeps the EVSE for it.</summary>
        Paying,

        /// <summary>Paid for; the station was asked to start.</summary>
        Starting,

        /// <summary>The station said the transaction started.</summary>
        Charging,

        /// <summary>The station was asked to stop.</summary>
        Stopping,

        /// <summary>The transaction ended; what it cost was taken.</summary>
        Ended,

        /// <summary>It never started: see <see cref="WebPaymentSession.Failure"/>.</summary>
        Failed

    }


    /// <summary>
    /// Why a payment session never started.
    /// </summary>
    public static class WebPaymentFailures
    {

        /// <summary>The payment provider said no.</summary>
        public const String  Declined  = "declined";

        /// <summary>The payment provider did not answer in time.</summary>
        public const String  Timeout   = "timeout";

        /// <summary>The station would not start, or did not say it had.</summary>
        public const String  Refused   = "refused";

        /// <summary>The station could not be reached when it had to be.</summary>
        public const String  Offline   = "offline";

    }


    /// <summary>
    /// Where taking what a charge cost stands.
    /// </summary>
    public static class WebPaymentCaptures
    {

        /// <summary>Not yet taken: tried again until it is, or until it is given up on.</summary>
        public const String  Pending   = "pending";

        /// <summary>Taken from the amount held; the rest let go of.</summary>
        public const String  Captured  = "captured";

        /// <summary>Nothing was owed: all of the amount held let go of.</summary>
        public const String  Released  = "released";

        /// <summary>Given up on: the payment provider would not take it.</summary>
        public const String  Failed    = "failed";

    }


    /// <summary>
    /// One payment page opened with a good code, and - once paid for - the
    /// charge it bought.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Written to disk from the moment money is involved.</b> A session
    /// that was only looked at lives in memory for a quarter of an hour; one
    /// that went to the payment provider is written whole, so that a restart
    /// of the CSMS during a charge loses neither what is owed nor the stop
    /// button (see <see cref="WebPaymentStore"/>).
    /// </para>
    /// <para>
    /// <b>The tariff is frozen when it is paid for.</b> What the page showed -
    /// the prices for a charge started then - is kept with a hash of the OCPI
    /// tariff it came from. What the charge costs is worked out from that, not
    /// from the tariff as it is when the charge ends.
    /// </para>
    /// <para>
    /// <b>The right to stop is a key, not a name.</b> Only its SHA-256 is kept:
    /// a copy of the file is not a stop button for every charge in it.
    /// </para>
    /// <para>
    /// Changed only under the CSMS's lock of the web payments.
    /// </para>
    /// </remarks>
    public sealed class WebPaymentSession
    {

        #region Properties

        /// <summary>What the page's address carries instead of the code.</summary>
        public String           Id                  { get; }

        /// <summary>The station's public name.</summary>
        public String           PayId               { get; }

        /// <summary>The name the station connects under.</summary>
        public String           Station             { get; }

        /// <summary>Its EVSE, as OCPP counts them.</summary>
        public UInt16           EVSEId              { get; }

        /// <summary>When the page was opened.</summary>
        public DateTimeOffset   Opened              { get; }

        /// <summary>Until when it may still be paid for; after that, until when it is kept.</summary>
        public DateTimeOffset   ValidUntil          { get; set; }

        public WebPaymentState  State               { get; set; } = WebPaymentState.Checked;

        /// <summary>Why it never started, one of <see cref="WebPaymentFailures"/>.</summary>
        public String?          Failure             { get; set; }

        /// <summary>
        /// The code that opened it, so that paying can use it up. Never
        /// written to disk: once paid, it is spent.
        /// </summary>
        public String?          Code                { get; set; }

        /// <summary>The SHA-256, in hex, of the key that may stop it.</summary>
        public String?          HolderKeyHash       { get; set; }

        public String?          Provider            { get; set; }
        public String?          PaymentId           { get; set; }
        public Decimal?         HoldAmount          { get; set; }
        public String?          Currency            { get; set; }
        public DateTimeOffset?  PaymentDeadline     { get; set; }

        /// <summary>The tariff as the page showed it when it was paid for.</summary>
        public JObject?         Tariff              { get; set; }

        /// <summary>The SHA-256, in hex, of the OCPI tariff it was shown from.</summary>
        public String?          TariffHash          { get; set; }

        /// <summary>
        /// The OCPI tariff itself, as it was when it was paid for: what the
        /// charge is settled by. Null for a session paid for before phase 3.
        /// </summary>
        public JObject?         TariffOCPI          { get; set; }

        /// <summary>The time zone of the location, as the tariff was shown in.</summary>
        public String?          TimeZone            { get; set; }

        /// <summary>The token the station was told to start with: made for this session, and for nothing else.</summary>
        public String?          IdToken             { get; set; }
        public UInt64?          RemoteStartId       { get; set; }
        public String?          TransactionId       { get; set; }

        public DateTimeOffset?  StartRequested      { get; set; }
        public DateTimeOffset?  Started             { get; set; }
        public DateTimeOffset?  Ended               { get; set; }

        /// <summary>What the meter counted since the start, in Wh.</summary>
        public Decimal          EnergyWh            { get; set; }

        /// <summary>The meter as it stood at the start, in Wh, where the station said.</summary>
        public Decimal?         MeterStartWh        { get; set; }

        public String?          StoppedReason       { get; set; }

        /// <summary>
        /// The document the meter signed the charge with, as the station sent
        /// it: OCMF - for the receipt, and whoever wants to check it.
        /// </summary>
        public String?          SignedMeterData     { get; set; }

        /// <summary>
        /// The public key of the meter the station sent with it, where it sent
        /// one: OCPP 1.6 has no place for it.
        /// </summary>
        public String?          MeterPublicKey      { get; set; }

        /// <summary>
        /// An end the station said, signed without the key of its meter, that
        /// waits for the key to be asked for: when it ended, why, and whether
        /// over OCPP 1.6. Written down, so that a CSMS started anew asks again
        /// and settles it - see CSMS.MeterKeys.cs.
        /// </summary>
        public DateTimeOffset?  KeylessEndAt        { get; set; }
        public String?          KeylessEndReason    { get; set; }
        public Boolean          KeylessEndOCPP16    { get; set; }

        /// <summary>
        /// What the meter said while the charge ran, since its start - the
        /// settlement is worked out from it.
        /// </summary>
        public List<ChargeSample>  Samples          { get; } = [];

        /// <summary>
        /// The tariffs the CSMS gave the charge while it ran, in the order it
        /// asked the station - each from when the station took it, those it did
        /// not take left out (see <see cref="WebPaymentTariffChange"/>).
        /// </summary>
        public List<WebPaymentTariffChange>  TariffChanges  { get; } = [];

        /// <summary>What it cost, by the frozen tariff.</summary>
        public Decimal?         Cost                { get; set; }

        /// <summary>What it cost, line by line, once it ended.</summary>
        public JObject?         Settlement          { get; set; }

        /// <summary>Whether it was stopped for having cost what was held.</summary>
        public Boolean          LimitReached        { get; set; }

        /// <summary>What was taken of the amount held.</summary>
        public Decimal?         Captured            { get; set; }

        /// <summary>Where taking it stands, one of <see cref="WebPaymentCaptures"/>.</summary>
        public String?          CaptureState        { get; set; }

        /// <summary>How often it was tried, and when it is tried next.</summary>
        public Int32            CaptureAttempts     { get; set; }
        public DateTimeOffset?  NextCaptureAt       { get; set; }

        /// <summary>Whether it is being tried right now: never written.</summary>
        internal Boolean        Capturing           { get; set; }

        /// <summary>
        /// The receipt's number: the day it ended, and the start of the
        /// session's id - which no two sessions share in practice, and which
        /// gives nothing away that the receipt's link does not.
        /// </summary>
        public String?          ReceiptNumber
            => Ended.HasValue
                   ? $"WP-{Ended.Value.UtcDateTime:yyyyMMdd}-{Id[..Math.Min(8, Id.Length)].ToUpperInvariant()}"
                   : null;

        /// <summary>
        /// Whether it is past being looked at: money is or was involved, so
        /// it is written to disk.
        /// </summary>
        public Boolean          IsKept
            => State != WebPaymentState.Checked;

        /// <summary>
        /// Whether a charge is under way or about to be, at its EVSE.
        /// </summary>
        public Boolean          HoldsTheEVSE
            => State is WebPaymentState.Paying
                     or WebPaymentState.Starting
                     or WebPaymentState.Charging
                     or WebPaymentState.Stopping;

        /// <summary>How many readings are kept at most; more are thinned out.</summary>
        public const Int32      MaxSamples          = 5000;

        private V.Tariff?       parsedTariff;

        #endregion

        #region Constructor(s)

        public WebPaymentSession(String          Id,
                                 String          PayId,
                                 String          Station,
                                 UInt16          EVSEId,
                                 DateTimeOffset  Opened,
                                 DateTimeOffset  ValidUntil)
        {
            this.Id          = Id;
            this.PayId       = PayId;
            this.Station     = Station;
            this.EVSEId      = EVSEId;
            this.Opened      = Opened;
            this.ValidUntil  = ValidUntil;
        }

        #endregion


        #region Keys

        /// <summary>
        /// 128 bits nobody can guess, as they go into a URL.
        /// </summary>
        public static String NewId()
            => Base64URL(RandomNumberGenerator.GetBytes(16));

        /// <summary>
        /// 256 bits for the key that may stop a charge.
        /// </summary>
        public static String NewKey()
            => Base64URL(RandomNumberGenerator.GetBytes(32));

        public static String HashOf(String Text)
            => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Text))).ToLowerInvariant();

        /// <summary>
        /// Whether the given key is the one that may stop this session - in
        /// constant time.
        /// </summary>
        public Boolean IsHeldBy(String? Key)
        {

            if (String.IsNullOrEmpty(Key) || HolderKeyHash is null)
                return false;

            return CryptographicOperations.FixedTimeEquals(
                       Encoding.ASCII.GetBytes(HashOf(Key.Trim())),
                       Encoding.ASCII.GetBytes(HolderKeyHash)
                   );

        }

        private static String Base64URL(Byte[] Bytes)
            => Convert.ToBase64String(Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        #endregion

        #region AddSample(Sample) / Settle(Until)

        /// <summary>
        /// Keep what the meter said. Beyond <see cref="MaxSamples"/>, every
        /// other reading that does not say whether the car charges is let go
        /// of: the settlement then takes the energy to have flowed evenly over
        /// a little longer, which is all a station that reports this often can
        /// mean anyway.
        /// </summary>
        public void AddSample(ChargeSample Sample)
        {

            Samples.Add(Sample);

            if (Samples.Count <= MaxSamples)
                return;

            var kept = new List<ChargeSample>(MaxSamples);

            for (var i = 0; i < Samples.Count; i++)
                if (i == 0 || i == Samples.Count - 1 || Samples[i].Charging.HasValue || i % 2 == 0)
                    kept.Add(Samples[i]);

            // Only readings that say whether the car charges: keep the newest.
            if (kept.Count > MaxSamples)
                kept.RemoveRange(1, kept.Count - MaxSamples);

            Samples.Clear();
            Samples.AddRange(kept);

        }

        /// <summary>
        /// What the charge cost up to the given moment, by the OCPI tariff it
        /// was paid for at; null where that tariff was not kept (paid for
        /// before phase 3) or cannot be read.
        /// </summary>
        public Settlement? Settle(DateTimeOffset Until)
        {

            if (TariffOCPI is null || Started is null)
                return null;

            if (parsedTariff is null)
            {
                if (!V.Tariff.TryParse(TariffOCPI, out var tariff, out _))
                    return null;
                parsedTariff = tariff;
            }

            var timeZone = TimeZoneOrUTC;

            // What the meter signed, where its document verified: the readings
            // the energy is cut at (see WebPaymentSettlement).
            var signed   = SignedMeterData is String document
                               ? CSMS.SignedReadingsOf(document, MeterPublicKey)
                               : [];

            // The tariff it was paid for at, and each the station took since,
            // from when it took it.
            var tariffs  = new List<(DateTimeOffset From, V.Tariff Tariff)> { (Started.Value, parsedTariff) };

            foreach (var change in TariffChanges)
                if (change.From is DateTimeOffset from && change.Parsed is V.Tariff changed)
                    tariffs.Add((from, changed));

            return WebPaymentSettlement.Settle(tariffs, timeZone, Started.Value, Until, Samples.Concat(signed));

        }

        /// <summary>
        /// The time zone of its location, as the page was opened; UTC where
        /// none is known.
        /// </summary>
        public TimeZoneInfo TimeZoneOrUTC

            => TimeZone is not null && TimeZoneInfo.TryFindSystemTimeZoneById(TimeZone, out var zone)
                   ? zone
                   : TimeZoneInfo.Utc;

        /// <summary>
        /// The tariff of OCPI it is under now: the last the station took, or
        /// the one it was paid for at.
        /// </summary>
        public JObject? TariffOCPINow

            => TariffChanges.LastOrDefault(change => change.From.HasValue)?.TariffOCPI ?? TariffOCPI;

        /// <summary>
        /// The tariff as the page shows it now: the last the station took, or
        /// the one it was paid for at.
        /// </summary>
        public JObject? TariffNow

            => TariffChanges.LastOrDefault(change => change.From.HasValue)?.Tariff ?? Tariff;

        #endregion

        #region StateName(State)

        /// <summary>
        /// A state as the page and the file say it.
        /// </summary>
        public static String StateName(WebPaymentState State)

            => State switch {
                   WebPaymentState.Checked   => "checked",
                   WebPaymentState.Paying    => "paying",
                   WebPaymentState.Starting  => "starting",
                   WebPaymentState.Charging  => "charging",
                   WebPaymentState.Stopping  => "stopping",
                   WebPaymentState.Ended     => "ended",
                   _                         => "failed"
               };

        private static WebPaymentState? StateOf(String? Name)

            => Name switch {
                   "paying"    => WebPaymentState.Paying,
                   "starting"  => WebPaymentState.Starting,
                   "charging"  => WebPaymentState.Charging,
                   "stopping"  => WebPaymentState.Stopping,
                   "ended"     => WebPaymentState.Ended,
                   "failed"    => WebPaymentState.Failed,
                   _           => null
               };

        #endregion


        #region ToJSON() / TryParse(JSON, out Session)

        /// <summary>
        /// The session as it is written to disk - without the code, which is
        /// spent, and with the hash of its key, never the key.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("id",          Id),
                           new JProperty("payId",       PayId),
                           new JProperty("station",     Station),
                           new JProperty("evse",        EVSEId),
                           new JProperty("opened",      Opened.ToString("o")),
                           new JProperty("validUntil",  ValidUntil.ToString("o")),
                           new JProperty("state",       StateName(State)),
                           new JProperty("energyWh",    EnergyWh)
                       );

            if (Failure         is not null) json.Add("failure",         Failure);
            if (HolderKeyHash   is not null) json.Add("holderKeyHash",   HolderKeyHash);
            if (Provider        is not null) json.Add("provider",        Provider);
            if (PaymentId       is not null) json.Add("paymentId",       PaymentId);
            if (HoldAmount      is not null) json.Add("holdAmount",      HoldAmount.Value);
            if (Currency        is not null) json.Add("currency",        Currency);
            if (PaymentDeadline is not null) json.Add("paymentDeadline", PaymentDeadline.Value.ToString("o"));
            if (Tariff          is not null) json.Add("tariff",          Tariff.DeepClone());
            if (TariffHash      is not null) json.Add("tariffHash",      TariffHash);
            if (TariffOCPI      is not null) json.Add("tariffOCPI",      TariffOCPI.DeepClone());
            if (TimeZone        is not null) json.Add("timeZone",        TimeZone);
            if (IdToken         is not null) json.Add("idToken",         IdToken);
            if (RemoteStartId   is not null) json.Add("remoteStartId",   RemoteStartId.Value.ToString(CultureInfo.InvariantCulture));
            if (TransactionId   is not null) json.Add("transactionId",   TransactionId);
            if (StartRequested  is not null) json.Add("startRequested",  StartRequested.Value.ToString("o"));
            if (Started         is not null) json.Add("started",         Started.Value.ToString("o"));
            if (Ended           is not null) json.Add("ended",           Ended.Value.ToString("o"));
            if (MeterStartWh    is not null) json.Add("meterStartWh",    MeterStartWh.Value);
            if (StoppedReason   is not null) json.Add("stoppedReason",   StoppedReason);
            if (SignedMeterData is not null) json.Add("signedMeterData", SignedMeterData);
            if (MeterPublicKey  is not null) json.Add("meterPublicKey",  MeterPublicKey);

            if (KeylessEndAt is DateTimeOffset keylessEnd)
            {
                var end = new JObject(new JProperty("at", keylessEnd.ToString("o")));
                if (KeylessEndReason is not null) end.Add("reason", KeylessEndReason);
                if (KeylessEndOCPP16)             end.Add("ocpp16", true);
                json.Add("keylessEnd", end);
            }

            if (Cost           is not null) json.Add("cost",            Cost.Value);
            if (Captured        is not null) json.Add("captured",        Captured.Value);
            if (Settlement      is not null) json.Add("settlement",      Settlement.DeepClone());
            if (LimitReached)                json.Add("limitReached",    true);
            if (CaptureState    is not null) json.Add("captureState",    CaptureState);
            if (CaptureAttempts > 0)         json.Add("captureAttempts", CaptureAttempts);
            if (NextCaptureAt   is not null) json.Add("nextCaptureAt",   NextCaptureAt.Value.ToString("o"));

            if (TariffChanges.Count > 0)
                json.Add("tariffChanges", new JArray(TariffChanges.Select(change => change.ToJSON())));

            if (Samples.Count > 0)
                json.Add("samples", new JArray(Samples.Select(sample => {
                                        var entry = new JArray(sample.At.ToString("o"), sample.EnergyWh);
                                        if (sample.Charging is Boolean charging)
                                            entry.Add(charging);
                                        return entry;
                                    })));

            return json;

        }

        /// <summary>
        /// A session as it was written to disk; false for anything that is not
        /// one - a session in the file that cannot be read is let go of, not
        /// guessed at.
        /// </summary>
        public static Boolean TryParse(JObject JSON, out WebPaymentSession? Session)
        {

            Session = null;

            var id       = JSON.Value<String>("id");
            var payId    = JSON.Value<String>("payId");
            var station  = JSON.Value<String>("station");
            var state    = StateOf(JSON.Value<String>("state"));

            if (String.IsNullOrEmpty(id)      ||
                String.IsNullOrEmpty(payId)   ||
                String.IsNullOrEmpty(station) ||
                state is null                 ||
                JSON["evse"]?.Type != JTokenType.Integer ||
                !Timestamp(JSON, "opened",     out var opened) ||
                !Timestamp(JSON, "validUntil", out var validUntil))
            {
                return false;
            }

            var evse = JSON.Value<Int64>("evse");

            if (evse is < 1 or > UInt16.MaxValue)
                return false;

            Session = new WebPaymentSession(id, payId, station, (UInt16) evse, opened!.Value, validUntil!.Value) {
                          State            = state.Value,
                          Failure          = JSON.Value<String>("failure"),
                          HolderKeyHash    = JSON.Value<String>("holderKeyHash"),
                          Provider         = JSON.Value<String>("provider"),
                          PaymentId        = JSON.Value<String>("paymentId"),
                          HoldAmount       = JSON.Value<Decimal?>("holdAmount"),
                          Currency         = JSON.Value<String>("currency"),
                          Tariff           = JSON["tariff"] as JObject,
                          TariffHash       = JSON.Value<String>("tariffHash"),
                          TariffOCPI       = JSON["tariffOCPI"] as JObject,
                          TimeZone         = JSON.Value<String>("timeZone"),
                          IdToken          = JSON.Value<String>("idToken"),
                          RemoteStartId    = UInt64.TryParse(JSON.Value<String>("remoteStartId"), NumberStyles.None, CultureInfo.InvariantCulture, out var remoteStartId) ? remoteStartId : null,
                          TransactionId    = JSON.Value<String>("transactionId"),
                          EnergyWh         = JSON.Value<Decimal?>("energyWh") ?? 0,
                          MeterStartWh     = JSON.Value<Decimal?>("meterStartWh"),
                          StoppedReason    = JSON.Value<String>("stoppedReason"),
                          SignedMeterData  = JSON.Value<String>("signedMeterData"),
                          MeterPublicKey   = JSON.Value<String>("meterPublicKey"),
                          Cost             = JSON.Value<Decimal?>("cost"),
                          Captured         = JSON.Value<Decimal?>("captured"),
                          Settlement       = JSON["settlement"] as JObject,
                          LimitReached     = JSON.Value<Boolean?>("limitReached") ?? false,
                          CaptureState     = JSON.Value<String>("captureState"),
                          CaptureAttempts  = JSON.Value<Int32?>("captureAttempts") ?? 0
                      };

            Session.NextCaptureAt    = Timestamp(JSON, "nextCaptureAt",   out var nextCapture) ? nextCapture : null;

            // A reading that cannot be read is left out, not the session.
            foreach (var entry in (JSON["samples"] as JArray ?? []).OfType<JArray>())
                if (entry.Count >= 2                                      &&
                    entry[0].Type == JTokenType.String                    &&
                    DateTimeOffset.TryParse(entry[0].Value<String>(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) &&
                    entry[1].Type is JTokenType.Integer or JTokenType.Float)
                {
                    Session.Samples.Add(new ChargeSample(at,
                                                         entry[1].Value<Decimal>(),
                                                         entry.Count >= 3 && entry[2].Type == JTokenType.Boolean ? entry[2].Value<Boolean>() : null));
                }

            // A change that cannot be read is left out, not the session.
            foreach (var entry in (JSON["tariffChanges"] as JArray ?? []).OfType<JObject>())
                if (WebPaymentTariffChange.TryParse(entry, out var change))
                    Session.TariffChanges.Add(change!);

            Session.PaymentDeadline  = Timestamp(JSON, "paymentDeadline", out var deadline)  ? deadline  : null;
            Session.StartRequested   = Timestamp(JSON, "startRequested",  out var requested) ? requested : null;
            Session.Started          = Timestamp(JSON, "started",         out var started)   ? started   : null;
            Session.Ended            = Timestamp(JSON, "ended",           out var ended)     ? ended     : null;

            if (JSON["keylessEnd"] is JObject keylessEnd &&
                Timestamp(keylessEnd, "at", out var keylessEndAt))
            {
                Session.KeylessEndAt      = keylessEndAt;
                Session.KeylessEndReason  = keylessEnd.Value<String>("reason");
                Session.KeylessEndOCPP16  = keylessEnd.Value<Boolean?>("ocpp16") ?? false;
            }

            return true;

        }

        private static Boolean Timestamp(JObject JSON, String Name, out DateTimeOffset? Value)
        {

            Value = null;

            if (JSON.Value<String>(Name) is String text &&
                DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var timestamp))
            {
                Value = timestamp;
                return true;
            }

            return false;

        }

        #endregion

    }

}
