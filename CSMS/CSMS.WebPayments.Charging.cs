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

using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.Configuration;
using cloud.charging.open.CSMS.WebPayments;

using OCPPv2_1       = cloud.charging.open.protocols.OCPPv2_1;
using OCPPv2_1_CSMS  = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// Phase 2 of docs/WebPayment-Concept.md in CSMSCLI: paying for a charge
    /// on the payment page, and starting and stopping it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The way through.</b> "Pay" uses up the code the page was opened
    /// with, tells the station to keep the EVSE (NotifyWebPaymentStarted), and
    /// sends the phone to the payment provider with the amount to hold. When
    /// the provider says yes, the station is asked to start
    /// (RequestStartTransaction) with a token made for this session alone and
    /// the amount held as its limit - the station stops by itself before the
    /// charge costs more, should the CSMS be gone by then. The station's
    /// TransactionEvents say how it goes; when the transaction ends, what it
    /// cost by the tariff of the moment it was paid for is taken, and the rest
    /// let go of.
    /// </para>
    /// <para>
    /// <b>What does not go through.</b> A provider that says no or nothing,
    /// a station that refuses or cannot be reached: the hold is cancelled, the
    /// station told (NotifyWebPaymentFailed) to give the EVSE free again, and
    /// the page says why.
    /// </para>
    /// <para>
    /// <b>Who may stop.</b> Whoever holds the key that "Pay" handed out - in
    /// a cookie of the payment server, and in a link the page offers to keep.
    /// There is no sign-in, and the session id alone only shows how it goes.
    /// </para>
    /// <para>
    /// <b>OCPP 2.1 only, for now.</b> A station of OCPP 1.6 shows its price,
    /// and the page says paying is not possible there (phase 4).
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// The directory beside the configuration file the payment sessions
        /// are kept in, and the file.
        /// </summary>
        public const           String    WebPaymentsDirectoryName     = "webpayments";
        public const           String    WebPaymentSessionsFileName   = "sessions.json";

        /// <summary>
        /// How often is looked for payments whose time is up.
        /// </summary>
        public static readonly TimeSpan  WebPaymentSweepPeriod        = TimeSpan.FromSeconds(1);

        /// <summary>
        /// How long a station is given to say a transaction started, once it
        /// accepted to start one.
        /// </summary>
        public static readonly TimeSpan  WebPaymentStartTimeout       = TimeSpan.FromMinutes(1);

        /// <summary>
        /// How long a station is given to answer a request of the payment page.
        /// </summary>
        public static readonly TimeSpan  WebPaymentRequestTimeout     = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long a charge that was paid for stays to be looked at - its
        /// receipt -, and one that never started.
        /// </summary>
        public static readonly TimeSpan  KeepEndedWebPaymentsFor      = TimeSpan.FromDays(7);
        public static readonly TimeSpan  KeepFailedWebPaymentsFor     = TimeSpan.FromDays(1);

        /// <summary>
        /// How long a session that was paid for, and has not ended, is kept at
        /// most: a charge that never says it ended is not owed for ever.
        /// </summary>
        public static readonly TimeSpan  KeepRunningWebPaymentsFor    = TimeSpan.FromDays(3);

        #endregion


        #region (private) BuildWebPaymentTransactions()

        /// <summary>
        /// Follow the TransactionEvents of the stations, once they were
        /// answered - as the StatusNotifications are, and for the same reason:
        /// one a station sent in the name of another is dropped before then.
        /// </summary>
        private void BuildWebPaymentTransactions()
        {

            csms01.OCPP.OUT.OnTransactionEventResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (paySessions.IsEmpty)
                    return Task.CompletedTask;

                return TransactionEventOfAWebPayment(request);

            };

        }

        #endregion


        #region (private) SessionHolding(Station, EVSEId)

        /// <summary>
        /// The payment session a charge at the EVSE is under way or about to be
        /// for, where there is one.
        /// </summary>
        private WebPaymentSession? SessionHolding(String  Station,
                                                  UInt16  EVSEId)

            => paySessions.Values.FirstOrDefault(session => session.HoldsTheEVSE      &&
                                                            session.EVSEId  == EVSEId &&
                                                            session.Station == Station);

        #endregion

        #region (private) PaymentJSON(Station, Currency)

        /// <summary>
        /// Whether the page offers to pay, and how much is held.
        /// </summary>
        private JObject PaymentJSON(WebPaymentStation  Station,
                                    String             Currency)
        {

            var available = payProvider is not null && !SpeaksOCPP16(Station.Station);

            var json = new JObject(new JProperty("available", available));

            if (available)
            {
                json.Add("provider",        payProvider!.Name);
                json.Add("hold",            webPayments.Hold);
                json.Add("currency",        Currency);
                json.Add("timeoutSeconds",  (Int32) webPayments.Timeout.TotalSeconds);
            }

            return json;

        }

        #endregion

        #region IsWebPaymentToken(Station, IdToken)

        /// <summary>
        /// Whether the given token is the one a payment session started a
        /// charge with at the given station - which no roaming partner knows,
        /// and which an Authorize of the station is to be told is good.
        /// </summary>
        public Boolean IsWebPaymentToken(String  Station,
                                         String  IdToken)

            => paySessions.Values.Any(session => session.State is WebPaymentState.Starting
                                                                or WebPaymentState.Charging
                                                                or WebPaymentState.Stopping &&
                                                 session.Station == Station                  &&
                                                 session.IdToken is not null                 &&
                                                 CryptographicOperations.FixedTimeEquals(
                                                     System.Text.Encoding.UTF8.GetBytes(session.IdToken),
                                                     System.Text.Encoding.UTF8.GetBytes(IdToken)
                                                 ));

        #endregion


        #region PayForWebPayment(Id, Caller)

        /// <summary>
        /// "Pay" on the page: use up the code, have the station keep the EVSE,
        /// and hold the money.
        /// </summary>
        /// <param name="Id">The session's id.</param>
        /// <param name="Caller">Who asks: the client's address, as a key of the rate limit.</param>
        /// <returns>The answer, and the key that may stop the charge - for the page alone.</returns>
        public async Task<(WebPaymentAnswer Answer, String? Key)> PayForWebPayment(String?  Id,
                                                                                   String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (checksPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return (WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter), null);

            if (String.IsNullOrEmpty(Id)                       ||
                !paySessions.TryGetValue(Id, out var session)  ||
                session.ValidUntil <= now)
            {
                return (WebPaymentAnswer.Refused(WebPaymentReasons.Gone), null);
            }

            if (session.IsKept)
                return (WebPaymentAnswer.Refused(WebPaymentReasons.NotNow), null);

            var station = webPayments.StationsOrNone.FirstOrDefault(candidate => candidate.PayId == session.PayId);

            if (station is null)
                return (WebPaymentAnswer.Refused(WebPaymentReasons.Gone), null);

            if (payProvider is null || SpeaksOCPP16(station.Station))
                return (WebPaymentAnswer.Refused(WebPaymentReasons.NoPayment), null);

            // Everything the view was sold on, once more: a minute may have
            // passed since the page was opened.
            if (WhyNotSoldAt(station, session.EVSEId, now, out var view) is String reason)
                return (WebPaymentAnswer.Refused(reason), null);

            var (_, evse)  = WhereItStands(station.Station, session.EVSEId);
            var tariff     = AdHocTariffOf(station, evse, now)!;
            var key        = WebPaymentSession.NewKey();

            lock (payLock)
            {

                if (session.IsKept)
                    return (WebPaymentAnswer.Refused(WebPaymentReasons.NotNow), null);

                if (SessionHolding(session.Station, session.EVSEId) is not null)
                    return (WebPaymentAnswer.Refused(WebPaymentReasons.Busy), null);

                // A code pays once: a second phone with a photograph of the
                // same QR code gets as far as the price.
                if (session.Code is null ||
                    !usedCodes.TryAdd($"{station.PayId.ToUpperInvariant()}|{session.EVSEId}|{session.Code}", now + station.Validity * 3))
                {
                    return (WebPaymentAnswer.Refused(WebPaymentReasons.Used), null);
                }

                session.Code             = null;
                session.State            = WebPaymentState.Paying;
                session.HolderKeyHash    = WebPaymentSession.HashOf(key);
                session.Provider         = payProvider.Name;
                session.HoldAmount       = webPayments.Hold;
                session.Currency         = tariff.Currency.ISOCode;
                session.PaymentDeadline  = now + webPayments.Timeout;
                session.Tariff           = (JObject) view!["tariff"]!.DeepClone();
                session.TariffHash       = WebPaymentSession.HashOf(tariff.ToJSON().ToString(Newtonsoft.Json.Formatting.None));
                session.ValidUntil       = now + KeepRunningWebPaymentsFor;

                SaveWebPayments();

            }

            Log.Info($"A charge at the EVSE {session.EVSEId} of {station} is being paid for: {session.HoldAmount} {session.Currency} held, by '{session.Provider}'.", "webpayment");

            if (!await NotifyWebPaymentStarted(session))
            {
                await FailWebPayment(session, WebPaymentFailures.Offline, TellTheStation: false);
                return (WebPaymentAnswer.Refused(WebPaymentReasons.Offline), null);
            }

            WebPaymentHold hold;

            try
            {
                hold = await payProvider.Hold(session.Id, session.HoldAmount!.Value, session.Currency!);
            }
            catch (Exception e)
            {
                Log.Warning($"The payment provider '{payProvider.Name}' could not hold the money for the session of the EVSE {session.EVSEId} of {station}: {e.Message}", "webpayment");
                await FailWebPayment(session, WebPaymentFailures.Declined, TellTheStation: true);
                return (WebPaymentAnswer.Refused(WebPaymentReasons.NoPayment), null);
            }

            lock (payLock)
            {
                session.PaymentId = hold.PaymentId;
                SaveWebPayments();
            }

            var answer = KeptView(session, now);

            answer.JSON["redirect"] = hold.Redirect;

            return (answer, key);

        }

        #endregion

        #region WebPaymentAuthorized(PaymentId) / WebPaymentDeclined(PaymentId)

        /// <summary>
        /// The payment provider says the money is held: ask the station to start.
        /// </summary>
        /// <param name="PaymentId">The provider's name of the payment.</param>
        /// <returns>The session it was for, or null where none is waiting for it.</returns>
        public async Task<WebPaymentSession?> WebPaymentAuthorized(String PaymentId)
        {

            WebPaymentSession? session;

            lock (payLock)
            {

                session = paySessions.Values.FirstOrDefault(candidate => candidate.PaymentId == PaymentId &&
                                                                         candidate.State     == WebPaymentState.Paying);

                if (session is null)
                    return null;

                session.State           = WebPaymentState.Starting;
                session.StartRequested  = TimeProvider.GetUtcNow();
                session.RemoteStartId   = (UInt64) RandomNumberGenerator.GetInt32(1, Int32.MaxValue);
                session.IdToken         = "WP" + Convert.ToHexString(RandomNumberGenerator.GetBytes(10));

                SaveWebPayments();

            }

            try
            {

                var response = await csms01.OCPP.OUT.RequestStartTransaction(
                                         new OCPPv2_1_CSMS.RequestStartTransactionRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(session.Station)),
                                             OCPPv2_1.RemoteStart_Id.Parse(session.RemoteStartId!.Value),
                                             new OCPPv2_1.IdToken(session.IdToken!, OCPPv2_1.IdTokenType.Central),
                                             OCPPv2_1.EVSE_Id.Parse(session.EVSEId),
                                             TransactionLimits:  new OCPPv2_1.TransactionLimits(MaxCost: session.HoldAmount),
                                             RequestTimeout:     WebPaymentRequestTimeout,
                                             NetworkPath:        FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode == OCPPResultCode.OK &&
                    response.Status == OCPPv2_1.RequestStartStopStatus.Accepted)
                {

                    lock (payLock)
                    {

                        if (response.TransactionId.HasValue && session.TransactionId is null)
                            session.TransactionId = response.TransactionId.Value.ToString();

                        SaveWebPayments();

                    }

                    Log.Info($"The station {session.Station} accepted to start the charge paid for at its EVSE {session.EVSEId}.", "webpayment", "ocpp");

                    return session;

                }

                Log.Notice($"The station {session.Station} did not start the charge paid for at its EVSE {session.EVSEId}: " +
                           (response.Result.ResultCode == OCPPResultCode.OK ? response.Status.ToString() : WhyNot(response.Result)) + ".",
                           "webpayment", "ocpp");

            }
            catch (Exception e)
            {
                Log.Notice($"The station {session.Station} could not be asked to start the charge paid for at its EVSE {session.EVSEId}: {e.Message}", "webpayment", "ocpp");
            }

            await FailWebPayment(session, WebPaymentFailures.Refused, TellTheStation: true);

            return session;

        }

        /// <summary>
        /// The payment provider says no.
        /// </summary>
        /// <param name="PaymentId">The provider's name of the payment.</param>
        /// <returns>The session it was for, or null where none is waiting for it.</returns>
        public async Task<WebPaymentSession?> WebPaymentDeclined(String PaymentId)
        {

            var session = paySessions.Values.FirstOrDefault(candidate => candidate.PaymentId == PaymentId &&
                                                                         candidate.State     == WebPaymentState.Paying);

            if (session is not null)
                await FailWebPayment(session, WebPaymentFailures.Declined, TellTheStation: true);

            return session;

        }

        #endregion

        #region StopWebPayment(Id, Key, Caller)

        /// <summary>
        /// "Stop" on the page: whoever holds the key asks the station to end the
        /// charge.
        /// </summary>
        /// <param name="Id">The session's id.</param>
        /// <param name="Key">The key "Pay" handed out.</param>
        /// <param name="Caller">Who asks: the client's address, as a key of the rate limit.</param>
        public async Task<WebPaymentAnswer> StopWebPayment(String?  Id,
                                                           String?  Key,
                                                           String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (checksPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter);

            if (String.IsNullOrEmpty(Id)                       ||
                !paySessions.TryGetValue(Id, out var session)  ||
                session.ValidUntil <= now)
            {
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);
            }

            if (!session.IsHeldBy(Key))
                return WebPaymentAnswer.Refused(WebPaymentReasons.NotYours);

            if (session.State == WebPaymentState.Stopping)
                return KeptView(session, now);

            if (session.TransactionId is null ||
                session.State is not (WebPaymentState.Charging or WebPaymentState.Starting))
            {
                return WebPaymentAnswer.Refused(WebPaymentReasons.NotNow);
            }

            if (!IsConnected(session.Station))
                return WebPaymentAnswer.Refused(WebPaymentReasons.Offline);

            try
            {

                var response = await csms01.OCPP.OUT.RequestStopTransaction(
                                         new OCPPv2_1_CSMS.RequestStopTransactionRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(session.Station)),
                                             OCPPv2_1.Transaction_Id.Parse(session.TransactionId),
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode == OCPPResultCode.OK &&
                    response.Status == OCPPv2_1.RequestStartStopStatus.Accepted)
                {

                    lock (payLock)
                    {

                        if (session.State is WebPaymentState.Charging or WebPaymentState.Starting)
                        {
                            session.State = WebPaymentState.Stopping;
                            SaveWebPayments();
                        }

                    }

                    Log.Info($"The charge paid for at the EVSE {session.EVSEId} of {session.Station} is being stopped from the payment page.", "webpayment", "ocpp");

                    return KeptView(session, now);

                }

                Log.Notice($"The station {session.Station} did not stop the charge paid for at its EVSE {session.EVSEId}: " +
                           (response.Result.ResultCode == OCPPResultCode.OK ? response.Status.ToString() : WhyNot(response.Result)) + ".",
                           "webpayment", "ocpp");

            }
            catch (Exception e)
            {
                Log.Notice($"The station {session.Station} could not be asked to stop the charge paid for at its EVSE {session.EVSEId}: {e.Message}", "webpayment", "ocpp");
            }

            return WebPaymentAnswer.Refused(WebPaymentReasons.NotNow);

        }

        #endregion

        #region WebPaymentReceipt(Id, Caller)

        /// <summary>
        /// What a charge that ended cost - for whoever has its session id.
        /// </summary>
        public WebPaymentAnswer WebPaymentReceipt(String?  Id,
                                                  String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (viewsPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter);

            if (String.IsNullOrEmpty(Id)                       ||
                !paySessions.TryGetValue(Id, out var session)  ||
                session.ValidUntil <= now)
            {
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);
            }

            if (session.State != WebPaymentState.Ended)
                return WebPaymentAnswer.Refused(WebPaymentReasons.NotNow);

            return new WebPaymentAnswer(
                       true,
                       null,
                       new JObject(
                           new JProperty("ok",       true),
                           new JProperty("receipt",  ReceiptJSON(session))
                       )
                   );

        }

        #endregion


        #region (private) TransactionEventOfAWebPayment(Request)

        /// <summary>
        /// A TransactionEvent: where it is of a charge paid for on the page,
        /// how the charge goes.
        /// </summary>
        private async Task TransactionEventOfAWebPayment(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Request.TransactionInfo.Id.ToString();
            var remoteStartId  = Request.TransactionInfo.RemoteStartId;

            WebPaymentSession? ended = null;

            lock (payLock)
            {

                var session = paySessions.Values.FirstOrDefault(candidate =>
                                  candidate.Station == station &&
                                  candidate.State is WebPaymentState.Starting or WebPaymentState.Charging or WebPaymentState.Stopping &&
                                  (candidate.TransactionId == transactionId ||
                                   (remoteStartId.HasValue && candidate.RemoteStartId == remoteStartId.Value.Value)));

                if (session is null)
                    return;

                session.TransactionId ??= transactionId;

                foreach (var reading in EnergyReadingsOf(Request))
                {

                    session.MeterStartWh ??= reading;

                    if (reading - session.MeterStartWh.Value > session.EnergyWh)
                        session.EnergyWh = reading - session.MeterStartWh.Value;

                }

                if (Request.EventType == OCPPv2_1.TransactionEvents.Ended)
                {

                    session.State          = WebPaymentState.Ended;
                    session.Started      ??= Request.Timestamp;
                    session.Ended          = Request.Timestamp;
                    session.StoppedReason  = Request.TransactionInfo.StoppedReason?.ToString();
                    session.Cost           = CostOf(session, Request.Timestamp);
                    session.Captured       = Math.Min(session.Cost.Value, session.HoldAmount ?? session.Cost.Value);
                    session.ValidUntil     = TimeProvider.GetUtcNow() + KeepEndedWebPaymentsFor;

                    ended = session;

                }

                else
                {

                    if (session.State == WebPaymentState.Starting)
                        session.State = WebPaymentState.Charging;

                    session.Started ??= Request.Timestamp;

                }

                SaveWebPayments();

            }

            if (ended is null)
                return;

            Log.Info($"The charge paid for at the EVSE {ended.EVSEId} of {ended.Station} ended: {ended.EnergyWh / 1000m:0.###} kWh, {ended.Cost:0.00} {ended.Currency}.", "webpayment");

            if (payProvider is not null && ended.PaymentId is not null)
            {
                try
                {
                    await payProvider.Capture(ended.PaymentId, ended.Captured!.Value);
                }
                catch (Exception e)
                {
                    Log.Error($"What the charge paid for at the EVSE {ended.EVSEId} of {ended.Station} cost could not be taken by '{payProvider.Name}': {e.Message}", "webpayment");
                }
            }
            else
                Log.Error($"What the charge paid for at the EVSE {ended.EVSEId} of {ended.Station} cost cannot be taken: no payment provider is configured now.", "webpayment");

        }

        #endregion

        #region (private static) EnergyReadingsOf(Request)

        /// <summary>
        /// The readings of the meter of a TransactionEvent, in Wh.
        /// </summary>
        private static IEnumerable<Decimal> EnergyReadingsOf(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            foreach (var meterValue in Request.MeterValues)
                foreach (var sampled in meterValue.SampledValues)
                {

                    // No measurand is this one, as OCPP has it.
                    if (sampled.Measurand.HasValue &&
                        sampled.Measurand.Value != OCPPv2_1.Measurand.Energy_Active_Import_Register)
                    {
                        continue;
                    }

                    var unit        = sampled.UnitOfMeasure?.Unit.ToString() ?? "Wh";
                    var multiplier  = sampled.UnitOfMeasure?.Multiplier ?? 0;

                    var value       = sampled.Value * (Decimal) Math.Pow(10, multiplier);

                    if (String.Equals(unit, "kWh", StringComparison.OrdinalIgnoreCase))
                        value *= 1000;

                    yield return value;

                }

        }

        #endregion

        #region (private static) CostOf(Session, Until)

        /// <summary>
        /// What a charge costs by the tariff it was paid for at: energy, time
        /// and a flat fee, as the prices for a charge started then said them,
        /// within the tariff's least and most.
        /// </summary>
        /// <remarks>
        /// Phase 2: the prices of the moment it was paid for, for the whole
        /// charge, and none of those that depend on the car. Parking time is
        /// not counted: the station does not say when the car stopped taking
        /// energy. A settlement worth the name - elements that change during
        /// the charge, step sizes - is phase 3.
        /// </remarks>
        internal static Decimal CostOf(WebPaymentSession  Session,
                                       DateTimeOffset     Until)
        {

            var cost   = 0m;
            var kWh    = Session.EnergyWh / 1000m;
            var hours  = Session.Started.HasValue
                             ? (Decimal) Math.Max(0, (Until - Session.Started.Value).TotalHours)
                             : 0m;

            foreach (var price in (Session.Tariff?["now"] as JArray ?? []).OfType<JObject>())
            {

                if (price.Value<Boolean?>("conditional") == true)
                    continue;

                var amount = price.Value<Decimal?>("gross") ?? price.Value<Decimal?>("price") ?? 0m;

                cost += price.Value<String>("dimension") switch {
                            "ENERGY"  => amount * kWh,
                            "TIME"    => amount * hours,
                            "FLAT"    => amount,
                            _         => 0m
                        };

            }

            if (LimitOf(Session.Tariff?["minPrice"]) is Decimal least && cost < least)
                cost = least;

            if (LimitOf(Session.Tariff?["maxPrice"]) is Decimal most  && cost > most)
                cost = most;

            return Math.Round(cost, 2, MidpointRounding.AwayFromZero);

        }

        private static Decimal? LimitOf(JToken? Limit)

            => Limit is JObject limit
                   ? limit.Value<Decimal?>("inclVat") ?? limit.Value<Decimal?>("exclVat")
                   : null;

        #endregion


        #region (private) NotifyWebPaymentStarted(Session)

        /// <summary>
        /// Tell the station to keep the EVSE for a payment under way - false
        /// where it cannot be reached.
        /// </summary>
        /// <remarks>
        /// A station that answers but does not know the message (it is new in
        /// OCPP 2.1) is not a reason to stop: it starts nothing by itself, and
        /// the start is what is asked of it next.
        /// </remarks>
        private async Task<Boolean> NotifyWebPaymentStarted(WebPaymentSession Session)
        {

            if (!IsConnected(Session.Station))
                return false;

            try
            {

                var response = await csms01.OCPP.OUT.NotifyWebPaymentStarted(
                                         new OCPPv2_1_CSMS.NotifyWebPaymentStartedRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                                             OCPPv2_1.EVSE_Id.Parse(Session.EVSEId),
                                             webPayments.Timeout,
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode == OCPPResultCode.OK)
                    return true;

                if (response.Result.ResultCode == OCPPResultCode.Timeout)
                    return false;

                Log.Notice($"The station {Session.Station} was told of a payment at its EVSE {Session.EVSEId}, and answered: {WhyNot(response.Result)}.", "webpayment", "ocpp");

                return IsConnected(Session.Station);

            }
            catch (Exception e)
            {
                Log.Notice($"The station {Session.Station} could not be told of a payment at its EVSE {Session.EVSEId}: {e.Message}", "webpayment", "ocpp");
                return false;
            }

        }

        #endregion

        #region (private) FailWebPayment(Session, Failure, TellTheStation)

        /// <summary>
        /// A payment that will not start a charge: the hold cancelled, the
        /// station told to give the EVSE free.
        /// </summary>
        private async Task FailWebPayment(WebPaymentSession  Session,
                                          String             Failure,
                                          Boolean            TellTheStation)
        {

            lock (payLock)
            {

                if (Session.State is not (WebPaymentState.Paying or WebPaymentState.Starting))
                    return;

                Session.State       = WebPaymentState.Failed;
                Session.Failure     = Failure;
                Session.ValidUntil  = TimeProvider.GetUtcNow() + KeepFailedWebPaymentsFor;

                SaveWebPayments();

            }

            Log.Notice($"The payment for the EVSE {Session.EVSEId} of {Session.Station} did not start a charge: {Failure}.", "webpayment");

            if (payProvider is not null && Session.PaymentId is not null)
            {
                try
                {
                    await payProvider.Cancel(Session.PaymentId);
                }
                catch (Exception e)
                {
                    Log.Error($"The money held for the EVSE {Session.EVSEId} of {Session.Station} could not be let go of by '{payProvider.Name}': {e.Message}", "webpayment");
                }
            }

            if (TellTheStation && IsConnected(Session.Station))
            {
                try
                {
                    await csms01.OCPP.OUT.DataTransfer(
                              new OCPPv2_1_CSMS.NotifyWebPaymentFailedRequest(
                                  SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                                  OCPPv2_1.EVSE_Id.Parse(Session.EVSEId),
                                  I18NString.Create(Failure),
                                  RequestTimeout:  WebPaymentRequestTimeout,
                                  NetworkPath:     FromThisCSMS
                              )
                          );
                }
                catch (Exception e)
                {
                    Log.Notice($"The station {Session.Station} could not be told that the payment at its EVSE {Session.EVSEId} failed: {e.Message}", "webpayment", "ocpp");
                }
            }

        }

        #endregion

        #region (private) SweepWebPayments()

        /// <summary>
        /// Give up on what took too long, and let go of what is over.
        /// </summary>
        private void SweepWebPayments()
        {

            try
            {

                var now      = TimeProvider.GetUtcNow();
                var failing  = new List<(WebPaymentSession Session, String Failure)>();

                lock (payLock)
                {

                    var changed = false;

                    foreach (var session in paySessions.Values)
                    {

                        if (session.State == WebPaymentState.Paying &&
                            session.PaymentDeadline <= now)
                        {
                            failing.Add((session, WebPaymentFailures.Timeout));
                        }

                        else if (session.State == WebPaymentState.Starting &&
                                 session.Started is null                   &&
                                 session.StartRequested + WebPaymentStartTimeout <= now)
                        {
                            failing.Add((session, WebPaymentFailures.Refused));
                        }

                        else if (session.ValidUntil <= now)
                        {

                            if (session.HoldsTheEVSE)
                                Log.Error($"The charge paid for at the EVSE {session.EVSEId} of {session.Station} never said it ended, and is let go of unsettled.", "webpayment");

                            paySessions.TryRemove(session.Id, out _);
                            changed |= session.IsKept;

                        }

                    }

                    foreach (var used in usedCodes.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToArray())
                        usedCodes.TryRemove(used, out _);

                    if (changed)
                        SaveWebPayments();

                }

                foreach (var (session, failure) in failing)
                    _ = FailWebPayment(session, failure, TellTheStation: true);

            }
            catch (Exception e)
            {
                Log.Error($"Looking for payments whose time is up failed: {e.Message}", "webpayment");
            }

        }

        #endregion

        #region (private) SaveWebPayments()

        /// <summary>
        /// Write the sessions money is involved in. Called under the lock.
        /// </summary>
        private void SaveWebPayments()

            => payStore?.Save(paySessions.Values.Where(session => session.IsKept).ToArray());

        #endregion


        #region (private) KeptView(Session, Now)

        /// <summary>
        /// A session that was paid for, as the page shows it: where, at what
        /// price, how far, and - once it ended - the receipt.
        /// </summary>
        private WebPaymentAnswer KeptView(WebPaymentSession  Session,
                                          DateTimeOffset     Now)
        {

            var stationId     = NetworkingNode_Id.Parse(Session.Station);
            var (location, evse) = WhereItStands(stationId, Session.EVSEId);

            var json = new JObject(
                           new JProperty("ok",          true),
                           new JProperty("session",     Session.Id),
                           new JProperty("state",       WebPaymentSession.StateName(Session.State)),
                           new JProperty("validUntil",  Session.ValidUntil.ToString("o")),
                           new JProperty("station",     new JObject(
                                                            new JProperty("payId",     Session.PayId),
                                                            new JProperty("operator",  location?.Operator?.Name ?? BusinessDetails.Name),
                                                            new JProperty("location",  location is null
                                                                                           ? null
                                                                                           : new JObject(
                                                                                                 new JProperty("name",        location.Name),
                                                                                                 new JProperty("address",     location.Address),
                                                                                                 new JProperty("postalCode",  location.PostalCode),
                                                                                                 new JProperty("city",        location.City),
                                                                                                 new JProperty("country",     location.Country.Alpha3Code)
                                                                                             ))
                                                        )),
                           new JProperty("evse",        new JObject(
                                                            new JProperty("id",        Session.EVSEId.ToString()),
                                                            new JProperty("evseId",    evse?.EVSEId?.ToString()),
                                                            new JProperty("status",    evseStatuses.TryGetValue((Session.Station, Session.EVSEId), out var status) ? status.ToString() : "UNKNOWN")
                                                        )),
                           new JProperty("tariff",      Session.Tariff?.DeepClone()),
                           new JProperty("payment",     new JObject(
                                                            new JProperty("available",  true),
                                                            new JProperty("provider",   Session.Provider),
                                                            new JProperty("hold",       Session.HoldAmount),
                                                            new JProperty("currency",   Session.Currency),
                                                            new JProperty("deadline",   Session.PaymentDeadline?.ToString("o"))
                                                        ))
                       );

            if (Session.Failure is not null)
                json.Add("failure", Session.Failure);

            if (Session.Started.HasValue || Session.State is WebPaymentState.Charging or WebPaymentState.Stopping)
                json.Add("charging", new JObject(
                                         new JProperty("started",    Session.Started?.ToString("o")),
                                         new JProperty("energyKWh",  Math.Round(Session.EnergyWh / 1000m, 3)),
                                         new JProperty("costSoFar",  Session.Cost ?? CostOf(Session, Now)),
                                         new JProperty("canStop",    Session.TransactionId is not null &&
                                                                     Session.State is WebPaymentState.Charging or WebPaymentState.Starting)
                                     ));

            if (Session.State == WebPaymentState.Ended)
                json.Add("receipt", ReceiptJSON(Session));

            return new WebPaymentAnswer(true, null, json);

        }

        #endregion

        #region (private static) ReceiptJSON(Session)

        /// <summary>
        /// What a charge that ended cost, and what it is worked out from.
        /// </summary>
        private static JObject ReceiptJSON(WebPaymentSession Session)

            => new (
                   new JProperty("session",        Session.Id),
                   new JProperty("payId",          Session.PayId),
                   new JProperty("evse",           Session.EVSEId),
                   new JProperty("started",        Session.Started?.ToString("o")),
                   new JProperty("ended",          Session.Ended?.  ToString("o")),
                   new JProperty("durationMinutes", Session.Started.HasValue && Session.Ended.HasValue
                                                        ? Math.Round((Session.Ended.Value - Session.Started.Value).TotalMinutes, 1)
                                                        : null),
                   new JProperty("energyKWh",      Math.Round(Session.EnergyWh / 1000m, 3)),
                   new JProperty("currency",       Session.Currency),
                   new JProperty("cost",           Session.Cost),
                   new JProperty("held",           Session.HoldAmount),
                   new JProperty("captured",       Session.Captured),
                   new JProperty("stoppedReason",  Session.StoppedReason),
                   new JProperty("tariffId",       Session.Tariff?.Value<String>("id")),
                   new JProperty("tariffHash",     Session.TariffHash),
                   new JProperty("prices",         Session.Tariff?["now"]?.DeepClone())
               );

        #endregion

    }

}
