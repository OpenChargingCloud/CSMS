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
    /// <b>OCPP 1.6 too.</b> The same session, in the messages of OCPP 1.6 -
    /// see CSMS.WebPayments16.cs (phase 4).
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

            csms01.OCPP.OUT.OnTransactionEventResponseSent += async (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (!paySessions.IsEmpty)
                    await TransactionEventOfAWebPayment(request);

                // Paid for with EV Taler: see CSMS.EVTaler.Charging.cs.
                if (!evTalerCharges.IsEmpty)
                    await TransactionEventOfEVTaler(request);

            };

            BuildWebPaymentTransactions16();
            BuildEVTalerCharging();

        }

        #endregion


        #region (internal) WebPaymentSessionById(Id)

        /// <summary>
        /// A payment session by its id, as it stands - for the tests.
        /// </summary>
        internal WebPaymentSession? WebPaymentSessionById(String Id)

            => paySessions.TryGetValue(Id, out var session) ? session : null;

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

            var available = payProvider is not null;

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

            if (payProvider is null)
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
                session.TariffOCPI       = tariff.ToJSON();
                session.TariffHash       = WebPaymentSession.HashOf(session.TariffOCPI.ToString(Newtonsoft.Json.Formatting.None));
                session.TimeZone         = view["tariff"]?["timeZone"]?.Value<String>();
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
                // 20 characters: as long as an idTag of OCPP 1.6 may be.
                session.IdToken         = "WP" + Convert.ToHexString(RandomNumberGenerator.GetBytes(9));

                SaveWebPayments();

            }

            var (accepted, transactionId, why) = SpeaksOCPP16(NetworkingNode_Id.Parse(session.Station))
                                                     ? await RemoteStart16(session)
                                                     : await RemoteStart21(session);

            if (accepted)
            {

                lock (payLock)
                {

                    if (transactionId is not null && session.TransactionId is null)
                        session.TransactionId = transactionId;

                    SaveWebPayments();

                }

                Log.Info($"The station {session.Station} accepted to start the charge paid for at its EVSE {session.EVSEId}.", "webpayment", "ocpp");

                return session;

            }

            Log.Notice($"The station {session.Station} did not start the charge paid for at its EVSE {session.EVSEId}: {why}", "webpayment", "ocpp");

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

        #region WebPaymentWebhook(Provider, Header, Body)

        /// <summary>
        /// What a webhook of a payment provider was answered.
        /// </summary>
        /// <param name="Accepted">Whether it was one: the provider need not send it again.</param>
        /// <param name="Error">Why not.</param>
        /// <param name="Session">The session it was about, where one waited for it.</param>
        public sealed record WebPaymentWebhookAnswer(Boolean             Accepted,
                                                     String?             Error,
                                                     WebPaymentSession?  Session);

        /// <summary>
        /// A webhook of the payment provider: believed once its signature, its
        /// age and its id were checked, and acted on once.
        /// </summary>
        /// <remarks>
        /// <b>A hold of another amount starts nothing.</b> A provider that says
        /// it holds less than was asked for, or in another currency, would buy
        /// a charge the CSMS cannot take the money for: the payment fails, and
        /// what was held is let go of.
        /// </remarks>
        /// <param name="Provider">Its name in the path.</param>
        /// <param name="Header">The request's header fields, by name.</param>
        /// <param name="Body">The request's body, as it came.</param>
        public async Task<WebPaymentWebhookAnswer> WebPaymentWebhook(String?                Provider,
                                                                     Func<String, String?>  Header,
                                                                     Byte[]                 Body)
        {

            if (payProvider is null || Provider != payProvider.Name)
                return new (false, "unknown provider", null);

            if (!payProvider.TryVerifyWebhook(Header, Body, TimeProvider.GetUtcNow(), out var @event, out var error))
            {
                Log.Notice($"A webhook of the payment provider '{payProvider.Name}' was turned away: {error}.", "webpayment");
                return new (false, error, null);
            }

            var session = paySessions.Values.FirstOrDefault(candidate => candidate.PaymentId == @event!.PaymentId);

            switch (@event!.Kind)
            {

                case WebPaymentEventKind.Authorized:

                    if (session is null || session.State != WebPaymentState.Paying)
                        return new (true, null, null);

                    if (@event.Amount != session.HoldAmount ||
                        !String.Equals(@event.Currency, session.Currency, StringComparison.OrdinalIgnoreCase))
                    {
                        Log.Error($"The payment provider '{payProvider.Name}' says it holds {@event.Amount} {@event.Currency} for the EVSE {session.EVSEId} of {session.Station}, but {session.HoldAmount} {session.Currency} were asked for: no charge.", "webpayment");
                        await FailWebPayment(session, WebPaymentFailures.Declined, TellTheStation: true);
                        return new (false, "not the amount asked for", session);
                    }

                    return new (true, null, await WebPaymentAuthorized(@event.PaymentId));

                case WebPaymentEventKind.Declined:
                    return new (true, null, await WebPaymentDeclined(@event.PaymentId));

                case WebPaymentEventKind.Captured:

                    if (session is not null && @event.Amount is Decimal taken && taken != session.Captured)
                        Log.Error($"The payment provider '{payProvider.Name}' says it took {taken} {@event.Currency} for the EVSE {session.EVSEId} of {session.Station}, but {session.Captured} {session.Currency} were asked for.", "webpayment");

                    return new (true, null, session);

                default:
                    return new (true, null, session);

            }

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

            var (accepted, why) = await RemoteStop(session);

            if (accepted)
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

            Log.Notice($"The station {session.Station} did not stop the charge paid for at its EVSE {session.EVSEId}: {why}", "webpayment", "ocpp");

            return WebPaymentAnswer.Refused(WebPaymentReasons.NotNow);

        }

        #endregion

        #region WebPaymentReceipt(Id, Caller)

        /// <summary>
        /// What a charge that ended cost - for whoever has its session id.
        /// </summary>
        public WebPaymentAnswer WebPaymentReceipt(String?  Id,
                                                  String   Caller)

            => ReceiptRefused(Id, Caller, out var session) ??
               new WebPaymentAnswer(
                   true,
                   null,
                   new JObject(
                       new JProperty("ok",       true),
                       new JProperty("receipt",  ReceiptJSON(session!))
                   )
               );

        #endregion

        #region (private) ReceiptRefused(Id, Caller, out Session)

        /// <summary>
        /// Why the receipt of a session - or a file of it - is not to be had:
        /// asked too often, no such session, or not ended. Null, and the
        /// session, where it is.
        /// </summary>
        private WebPaymentAnswer? ReceiptRefused(String?                 Id,
                                                 String                  Caller,
                                                 out WebPaymentSession?  Session)
        {

            Session = null;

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

            Session = session;
            return null;

        }

        #endregion


        #region (private) TransactionEventOfAWebPayment(Request)

        /// <summary>
        /// A TransactionEvent: where it is of a charge paid for on the page,
        /// how the charge goes.
        /// </summary>
        private Task TransactionEventOfAWebPayment(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Request.TransactionInfo.Id.ToString();
            var remoteStartId  = Request.TransactionInfo.RemoteStartId;

            WebPaymentSession? ended    = null;
            WebPaymentSession? tooMuch  = null;
            WebPaymentSession? keyless  = null;

            lock (payLock)
            {

                var session = paySessions.Values.FirstOrDefault(candidate =>
                                  candidate.Station == station &&
                                  candidate.State is WebPaymentState.Starting or WebPaymentState.Charging or WebPaymentState.Stopping &&
                                  !endsAwaitingTheKey.Contains(candidate.Id) &&
                                  (candidate.TransactionId == transactionId ||
                                   (remoteStartId.HasValue && candidate.RemoteStartId == remoteStartId.Value.Value)));

                if (session is null)
                    return Task.CompletedTask;

                session.TransactionId ??= transactionId;

                var ending        = Request.EventType == OCPPv2_1.TransactionEvents.Ended;
                var tooExpensive  = Progressed(session, Request.Timestamp, EnergyReadingsOf(Request), ChargingOf(Request), ending);

                KeepSigned(session, Request.MeterValues);

                TariffChangedAt(session.TariffChanges, Request);

                // Signed without its key: settled once it was asked for - see
                // CSMS.MeterKeys.cs.
                if (ending && NeedsTheMetersKey(session))
                {
                    endsAwaitingTheKey.Add(session.Id);
                    session.KeylessEndAt      = Request.Timestamp;
                    session.KeylessEndReason  = Request.TransactionInfo.StoppedReason?.ToString();
                    session.KeylessEndOCPP16  = false;
                    keyless = session;
                }

                else if (ending)
                {
                    EndedAt(session, Request.Timestamp, Request.TransactionInfo.StoppedReason?.ToString());
                    ended = session;
                }

                else if (tooExpensive)
                    tooMuch = session;

                SaveWebPayments();

            }

            // Not awaited: the station's answer comes over the connection
            // whose message is being handled here.
            if (keyless is not null)
                _ = Task.Run(() => EndWithTheMetersKey(keyless, Request.Timestamp, Request.TransactionInfo.StoppedReason?.ToString(), OCPP16: false));

            return AfterwardsOf(tooMuch, ended);

        }

        #endregion

        #region (private) Progressed(Session, At, Readings, Charging, Ending)

        /// <summary>
        /// What a station said of a charge paid for on the page - in whichever
        /// version of OCPP it said it: the readings of its meter, in Wh, and
        /// whether the car takes energy from then on. True where it now cost
        /// what was held, for the first time - never of the message that says
        /// it ended. Called under the lock.
        /// </summary>
        private Boolean Progressed(WebPaymentSession                                Session,
                                   DateTimeOffset                                   At,
                                   IEnumerable<(DateTimeOffset At, Decimal Wh)>     Readings,
                                   Boolean?                                         Charging,
                                   Boolean                                          Ending = false)
        {

            Session.Started ??= At;

            foreach (var (at, reading) in Readings)
            {

                Session.MeterStartWh ??= reading;

                if (reading - Session.MeterStartWh.Value > Session.EnergyWh)
                    Session.EnergyWh = reading - Session.MeterStartWh.Value;

                Session.AddSample(new ChargeSample(at, Math.Max(0, reading - Session.MeterStartWh.Value), null));

            }

            // Whether the car takes energy, from now on: what tells charging
            // from parking.
            if (Charging is Boolean charging)
                Session.AddSample(new ChargeSample(At, Session.EnergyWh, charging));

            if (Session.State == WebPaymentState.Starting)
                Session.State = WebPaymentState.Charging;

            // What was held is spent: stopped once, by the CSMS - a station of
            // OCPP 2.1 was given the same limit, should it not listen; one of
            // OCPP 1.6 has no such thing.
            if (!Ending                                    &&
                !Session.LimitReached                      &&
                Session.HoldAmount is Decimal held         &&
                Session.State is WebPaymentState.Charging  &&
                CostSoFar(Session, At) >= held)
            {
                Session.LimitReached = true;
                return true;
            }

            return false;

        }

        #endregion

        #region (private) EndedAt(Session, At, StoppedReason)

        /// <summary>
        /// The station says the charge ended: what it cost, by its settlement,
        /// and what is to be taken. Called under the lock.
        /// </summary>
        private void EndedAt(WebPaymentSession  Session,
                             DateTimeOffset     At,
                             String?            StoppedReason)
        {

            Session.State          = WebPaymentState.Ended;
            Session.Started      ??= At;
            Session.Ended          = At;
            Session.StoppedReason  = StoppedReason;

            var settlement         = Session.Settle(At);

            Session.Settlement     = settlement?.ToJSON();
            Session.Cost           = settlement?.Gross ?? CostOf(Session, At);

            // The price changed without a reading the meter signed at the
            // change: billed at the lowest price that held, and said.
            foreach (var error in settlement?.BillingErrors ?? [])
                Log.Warning($"Billing error in the charge paid for at the EVSE {Session.EVSEId} of {Session.Station}: the price changed between {error.From:u} and {error.To:u} without a signed meter reading at the change - {error.Quantity:0.###} {error.Unit} of {error.Dimension} billed at the lowest price that held, {error.Billed} of {String.Join(", ", error.Prices)}.",
                            "webpayment", "billing");
            Session.Captured       = Math.Min(Session.Cost.Value, Session.HoldAmount ?? Session.Cost.Value);
            Session.CaptureState   = WebPaymentCaptures.Pending;
            Session.NextCaptureAt  = TimeProvider.GetUtcNow();
            Session.Capturing      = true;
            Session.ValidUntil     = TimeProvider.GetUtcNow() + KeepEndedWebPaymentsFor;

        }

        #endregion

        #region (private) AfterwardsOf(TooMuch, Ended)

        /// <summary>
        /// What follows what a station said, once the lock is let go of: a
        /// charge that cost what was held is stopped, one that ended is paid.
        /// </summary>
        private async Task AfterwardsOf(WebPaymentSession?  TooMuch,
                                        WebPaymentSession?  Ended)
        {

            if (TooMuch is not null)
            {
                Log.Notice($"The charge paid for at the EVSE {TooMuch.EVSEId} of {TooMuch.Station} cost what was held, {TooMuch.HoldAmount} {TooMuch.Currency}, and is stopped.", "webpayment");

                // Not awaited: the station's answer comes over the connection
                // whose message is being handled here.
                _ = Task.Run(() => StopForTheLimit(TooMuch));
            }

            if (Ended is null)
                return;

            Log.Info($"The charge paid for at the EVSE {Ended.EVSEId} of {Ended.Station} ended: {Ended.EnergyWh / 1000m:0.###} kWh, {Ended.Cost:0.00} {Ended.Currency}.", "webpayment");

            await CaptureWebPayment(Ended);

        }

        #endregion

        #region (private static) EnergyReadingsOf(Request)

        /// <summary>
        /// The readings of the meter of a TransactionEvent, in Wh, and when
        /// they were taken.
        /// </summary>
        private static IEnumerable<(DateTimeOffset At, Decimal Wh)> EnergyReadingsOf(OCPPv2_1.CS.TransactionEventRequest Request)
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

                    yield return (meterValue.Timestamp, value);

                }

        }

        #endregion

        #region (private static) ChargingOf(Request)

        /// <summary>
        /// Whether a TransactionEvent says the car takes energy - null where
        /// it does not say.
        /// </summary>
        private static Boolean? ChargingOf(OCPPv2_1.CS.TransactionEventRequest Request)

            => Request.TransactionInfo.ChargingState switch {
                   OCPPv2_1.ChargingStates.Charging       => true,
                   OCPPv2_1.ChargingStates.EVConnected    or
                   OCPPv2_1.ChargingStates.SuspendedEV    or
                   OCPPv2_1.ChargingStates.SuspendedEVSE  or
                   OCPPv2_1.ChargingStates.Idle           => false,
                   _                                      => null
               };

        #endregion

        #region (private static) CostSoFar(Session, Until)

        /// <summary>
        /// What a charge cost up to the given moment, with VAT: by its
        /// settlement, or - for one paid for before phase 3 - as phase 2 did.
        /// </summary>
        private static Decimal CostSoFar(WebPaymentSession  Session,
                                         DateTimeOffset     Until)

            => Session.Settle(Until)?.Gross ?? CostOf(Session, Until);

        #endregion

        #region (private static) CostOf(Session, Until)

        /// <summary>
        /// What a charge costs by the tariff it was paid for at: energy, time
        /// and a flat fee, as the prices for a charge started then said them,
        /// within the tariff's least and most.
        /// </summary>
        /// <remarks>
        /// Phase 2, kept for the sessions paid for before phase 3 kept the
        /// OCPI tariff: the prices of the moment it was paid for, for the whole
        /// charge, and none of those that depend on the car. Every other one
        /// is settled by <see cref="WebPaymentSettlement"/>.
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

            if (SpeaksOCPP16(NetworkingNode_Id.Parse(Session.Station)))
                return await NotifyWebPaymentStarted16(Session);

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
                    if (SpeaksOCPP16(NetworkingNode_Id.Parse(Session.Station)))
                        await NotifyWebPaymentFailed16(Session, Failure);

                    else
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

        #region (private) StopForTheLimit(Session)

        /// <summary>
        /// Ask the station to end a charge that cost what was held.
        /// </summary>
        private async Task StopForTheLimit(WebPaymentSession Session)
        {

            if (Session.TransactionId is null || !IsConnected(Session.Station))
                return;

            var (accepted, why) = await RemoteStop(Session);

            if (accepted)
            {

                lock (payLock)
                {
                    if (Session.State == WebPaymentState.Charging)
                    {
                        Session.State = WebPaymentState.Stopping;
                        SaveWebPayments();
                    }
                }

                return;

            }

            Log.Notice($"The station {Session.Station} did not stop the charge at its EVSE {Session.EVSEId} that cost what was held: {why}", "webpayment", "ocpp");

        }

        #endregion

        #region (private) RemoteStart21(Session) / RemoteStop(Session) / RemoteStop21(Session)

        /// <summary>
        /// Ask a station of OCPP 2.1 to start the charge paid for, with the
        /// limit of what was held - and whether it said yes, under which
        /// transaction, or why not.
        /// </summary>
        private async Task<(Boolean Accepted, String? TransactionId, String Why)> RemoteStart21(WebPaymentSession Session)
        {

            try
            {

                var response = await csms01.OCPP.OUT.RequestStartTransaction(
                                         new OCPPv2_1_CSMS.RequestStartTransactionRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                                             OCPPv2_1.RemoteStart_Id.Parse(Session.RemoteStartId!.Value),
                                             new OCPPv2_1.IdToken(Session.IdToken!, OCPPv2_1.IdTokenType.Central),
                                             OCPPv2_1.EVSE_Id.Parse(Session.EVSEId),
                                             TransactionLimits:  new OCPPv2_1.TransactionLimits(MaxCost: Session.HoldAmount),
                                             RequestTimeout:     WebPaymentRequestTimeout,
                                             NetworkPath:        FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode != OCPPResultCode.OK)
                    return (false, null, WhyNot(response.Result) + ".");

                return response.Status == OCPPv2_1.RequestStartStopStatus.Accepted
                           ? (true,  response.TransactionId?.ToString(), "")
                           : (false, null,                               response.Status + ".");

            }
            catch (Exception e)
            {
                return (false, null, "it could not be asked: " + e.Message);
            }

        }

        /// <summary>
        /// Ask the station to end a charge paid for, in its version of OCPP -
        /// and whether it said yes, or why not.
        /// </summary>
        private Task<(Boolean Accepted, String Why)> RemoteStop(WebPaymentSession Session)

            => SpeaksOCPP16(NetworkingNode_Id.Parse(Session.Station))
                   ? RemoteStop16(Session)
                   : RemoteStop21(Session);

        private async Task<(Boolean Accepted, String Why)> RemoteStop21(WebPaymentSession Session)
        {

            try
            {

                var response = await csms01.OCPP.OUT.RequestStopTransaction(
                                         new OCPPv2_1_CSMS.RequestStopTransactionRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                                             OCPPv2_1.Transaction_Id.Parse(Session.TransactionId!),
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode != OCPPResultCode.OK)
                    return (false, WhyNot(response.Result) + ".");

                return response.Status == OCPPv2_1.RequestStartStopStatus.Accepted
                           ? (true,  "")
                           : (false, response.Status + ".");

            }
            catch (Exception e)
            {
                return (false, "it could not be asked: " + e.Message);
            }

        }

        #endregion

        #region (private) CaptureWebPayment(Session)

        /// <summary>
        /// How many times taking what a charge cost is tried, and how long is
        /// waited at most between two tries.
        /// </summary>
        public const           Int32     MaxCaptureAttempts   = 10;
        public static readonly TimeSpan  MaxCaptureBackoff    = TimeSpan.FromHours(1);

        /// <summary>
        /// Take what a charge that ended cost, and let go of the rest - or of
        /// all of it, where nothing is owed. Where the payment provider cannot
        /// now, it is tried again by the sweep, ever later, up to
        /// <see cref="MaxCaptureAttempts"/> times; a restart of the CSMS in
        /// between does not lose it.
        /// </summary>
        /// <remarks>Called with <see cref="WebPaymentSession.Capturing"/> set.</remarks>
        private async Task CaptureWebPayment(WebPaymentSession Session)
        {

            String? error = null;

            if (payProvider is null || Session.PaymentId is null)
                error = "no payment provider is configured now";

            else
            {
                try
                {

                    if (Session.Captured is > 0)
                        await payProvider.Capture(Session.PaymentId, Session.Captured.Value);
                    else
                        await payProvider.Cancel (Session.PaymentId);

                }
                catch (Exception e)
                {
                    error = e.Message;
                }
            }

            lock (payLock)
            {

                Session.Capturing = false;

                if (Session.CaptureState != WebPaymentCaptures.Pending)
                    return;

                Session.CaptureAttempts++;

                if (error is null)
                {
                    Session.CaptureState   = Session.Captured is > 0 ? WebPaymentCaptures.Captured : WebPaymentCaptures.Released;
                    Session.NextCaptureAt  = null;
                }

                else if (Session.CaptureAttempts >= MaxCaptureAttempts)
                {
                    Session.CaptureState   = WebPaymentCaptures.Failed;
                    Session.NextCaptureAt  = null;
                }

                else
                {
                    var wait = TimeSpan.FromSeconds(Math.Pow(2, Session.CaptureAttempts) * 5);
                    Session.NextCaptureAt  = TimeProvider.GetUtcNow() + (wait < MaxCaptureBackoff ? wait : MaxCaptureBackoff);
                }

                SaveWebPayments();

            }

            if (error is null)
                return;

            if (Session.CaptureState == WebPaymentCaptures.Failed)
                Log.Error($"What the charge paid for at the EVSE {Session.EVSEId} of {Session.Station} cost, {Session.Captured:0.00} {Session.Currency}, could not be taken after {Session.CaptureAttempts} tries, and is given up on: {error}", "webpayment");
            else
                Log.Warning($"What the charge paid for at the EVSE {Session.EVSEId} of {Session.Station} cost could not be taken yet (try {Session.CaptureAttempts} of {MaxCaptureAttempts}), and is tried again at {Session.NextCaptureAt:o}: {error}", "webpayment");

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

                var now        = TimeProvider.GetUtcNow();
                var failing    = new List<(WebPaymentSession Session, String Failure)>();
                var capturing  = new List<WebPaymentSession>();
                var keyless    = new List<WebPaymentSession>();

                MakeRoomForEVTalerPages(now);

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

                        else if (session.CaptureState == WebPaymentCaptures.Pending &&
                                 !session.Capturing                                 &&
                                 (session.NextCaptureAt ?? now) <= now)
                        {
                            session.Capturing = true;
                            capturing.Add(session);
                        }

                        // An end that waited for the key of its meter when this
                        // CSMS stopped: asked for again, and settled - see
                        // CSMS.MeterKeys.cs. Not let go of meanwhile.
                        else if (session.KeylessEndAt is not null &&
                                 !endsAwaitingTheKey.Contains(session.Id))
                        {
                            if (AskAgainNow(session.Id, session.Station, now))
                            {
                                endsAwaitingTheKey.Add(session.Id);
                                keyless.Add(session);
                            }
                        }

                        // Not let go of before what it cost was taken.
                        else if (session.ValidUntil <= now &&
                                 session.CaptureState != WebPaymentCaptures.Pending)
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

                foreach (var session in capturing)
                    _ = CaptureWebPayment(session);

                foreach (var session in keyless)
                {
                    Log.Info($"The charge paid for at the EVSE {session.EVSEId} of {session.Station} ended at {session.KeylessEndAt:o} and waited for the key of its meter when this CSMS stopped: it is asked for again, and the charge settled.", "webpayment", "transparency");
                    var (at, reason, ocpp16) = (session.KeylessEndAt!.Value, session.KeylessEndReason, session.KeylessEndOCPP16);
                    _ = Task.Run(() => EndWithTheMetersKey(session, at, reason, ocpp16));
                }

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

            // The tariff in force now: a change may be kept meanwhile.
            JObject? tariffNow;

            lock (payLock)
                tariffNow = Session.TariffNow?.DeepClone() as JObject;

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
                           new JProperty("tariff",      tariffNow),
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

            Decimal costSoFar;

            lock (payLock)
                costSoFar = Session.Cost ?? CostSoFar(Session, Now);

            if (Session.Started.HasValue || Session.State is WebPaymentState.Charging or WebPaymentState.Stopping)
                json.Add("charging", new JObject(
                                         new JProperty("started",    Session.Started?.ToString("o")),
                                         new JProperty("energyKWh",  Math.Round(Session.EnergyWh / 1000m, 3)),
                                         new JProperty("costSoFar",  costSoFar),
                                         new JProperty("limitReached", Session.LimitReached),
                                         new JProperty("canStop",    Session.TransactionId is not null &&
                                                                     Session.State is WebPaymentState.Charging or WebPaymentState.Starting)
                                     ));

            if (Session.State == WebPaymentState.Ended)
                json.Add("receipt", ReceiptJSON(Session));

            return new WebPaymentAnswer(true, null, json);

        }

        #endregion

        #region (private) ReceiptJSON(Session)

        /// <summary>
        /// What a charge that ended cost, and what it is worked out from.
        /// </summary>
        private JObject ReceiptJSON(WebPaymentSession Session)

            => new (
                   new JProperty("number",         Session.ReceiptNumber),
                   new JProperty("issuer",         webPayments.Issuer?.ToJSON()),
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
                   new JProperty("captureState",   Session.CaptureState),
                   new JProperty("limitReached",   Session.LimitReached),
                   new JProperty("settlement",     Session.Settlement?.DeepClone()),
                   new JProperty("stoppedReason",  Session.StoppedReason),
                   new JProperty("transparency",   TransparencyJSON(Session)),
                   new JProperty("tariffId",       Session.Tariff?.Value<String>("id")),
                   new JProperty("tariffHash",     Session.TariffHash),
                   new JProperty("prices",         Session.Tariff?["now"]?.DeepClone())
               );

        #endregion

    }

}
