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

        /// <summary>What it cost, by the frozen tariff.</summary>
        public Decimal?         Cost                { get; set; }

        /// <summary>What was taken of the amount held.</summary>
        public Decimal?         Captured            { get; set; }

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
            if (IdToken         is not null) json.Add("idToken",         IdToken);
            if (RemoteStartId   is not null) json.Add("remoteStartId",   RemoteStartId.Value.ToString(CultureInfo.InvariantCulture));
            if (TransactionId   is not null) json.Add("transactionId",   TransactionId);
            if (StartRequested  is not null) json.Add("startRequested",  StartRequested.Value.ToString("o"));
            if (Started         is not null) json.Add("started",         Started.Value.ToString("o"));
            if (Ended           is not null) json.Add("ended",           Ended.Value.ToString("o"));
            if (MeterStartWh    is not null) json.Add("meterStartWh",    MeterStartWh.Value);
            if (StoppedReason   is not null) json.Add("stoppedReason",   StoppedReason);
            if (Cost            is not null) json.Add("cost",            Cost.Value);
            if (Captured        is not null) json.Add("captured",        Captured.Value);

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
                          IdToken          = JSON.Value<String>("idToken"),
                          RemoteStartId    = UInt64.TryParse(JSON.Value<String>("remoteStartId"), NumberStyles.None, CultureInfo.InvariantCulture, out var remoteStartId) ? remoteStartId : null,
                          TransactionId    = JSON.Value<String>("transactionId"),
                          EnergyWh         = JSON.Value<Decimal?>("energyWh") ?? 0,
                          MeterStartWh     = JSON.Value<Decimal?>("meterStartWh"),
                          StoppedReason    = JSON.Value<String>("stoppedReason"),
                          Cost             = JSON.Value<Decimal?>("cost"),
                          Captured         = JSON.Value<Decimal?>("captured")
                      };

            Session.PaymentDeadline  = Timestamp(JSON, "paymentDeadline", out var deadline)  ? deadline  : null;
            Session.StartRequested   = Timestamp(JSON, "startRequested",  out var requested) ? requested : null;
            Session.Started          = Timestamp(JSON, "started",         out var started)   ? started   : null;
            Session.Ended            = Timestamp(JSON, "ended",           out var ended)     ? ended     : null;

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
