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

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;

using cloud.charging.open.protocols.WWCP.POI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.Configuration;

using EVSE_Id        = cloud.charging.open.protocols.WWCP.POI.EVSE_Id;
using StatusType     = cloud.charging.open.protocols.OCPI.StatusType;
using OCPPv2_1       = cloud.charging.open.protocols.OCPPv2_1;
using OCPPv2_1_CSMS  = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// A charge paid for with EV Taler, as this CSMS runs it for the backend
    /// of its EV Taler sessions: where, under which session, the credit it is
    /// limited to, and how far it got.
    /// </summary>
    public sealed class EVTalerCharge
    {

        /// <summary>The EV Taler session; the idToken the charge is started with.</summary>
        public String                  SessionId       { get; }

        /// <summary>The station, as it connects.</summary>
        public String                  Station         { get; }

        /// <summary>The EVSE of the station, by its number.</summary>
        public UInt16                  EVSEId          { get; }

        /// <summary>The EVSE, as the roaming network names it.</summary>
        public EVSE_Id            EVSE            { get; }

        /// <summary>The id of the remote start, told back with the transaction.</summary>
        public UInt64                  RemoteStartId   { get; }

        /// <summary>Who is told what happens.</summary>
        public IEVTalerChargingEvents  Events          { get; }

        /// <summary>The credit the charge is limited to now.</summary>
        public EVTalerChargingLimit    Limit           { get; internal set; }

        /// <summary>The transaction, once the station named it.</summary>
        public String?                 TransactionId   { get; internal set; }

        /// <summary>When it began, by the station's first event of it.</summary>
        public DateTimeOffset?         Started         { get; internal set; }

        /// <summary>
        /// Whether the backend was given the signed value of its start - with
        /// the start, or after it: a meter signs the reading a session began
        /// at once it was asked to begin it, and the station tells it then.
        /// </summary>
        public Boolean                 StartValueTold  { get; internal set; }

        /// <summary>The reading of the meter at its start, in Wh.</summary>
        public Decimal?                MeterStartWh    { get; internal set; }

        /// <summary>What it took so far, in Wh.</summary>
        public Decimal                 EnergyWh        { get; internal set; }

        /// <summary>Whether the backend asked to stop it.</summary>
        public Boolean                 StopAsked       { get; internal set; }

        /// <summary>Whether the station said it ended.</summary>
        public Boolean                 Ended           { get; internal set; }

        internal EVTalerCharge(String                  SessionId,
                               String                  Station,
                               UInt16                  EVSEId,
                               EVSE_Id            EVSE,
                               UInt64                  RemoteStartId,
                               EVTalerChargingLimit    Limit,
                               IEVTalerChargingEvents  Events)
        {
            this.SessionId      = SessionId;
            this.Station        = Station;
            this.EVSEId         = EVSEId;
            this.EVSE           = EVSE;
            this.RemoteStartId  = RemoteStartId;
            this.Limit          = Limit;
            this.Events         = Events;
        }

        /// <summary>
        /// What was delivered since the start, in the unit of its steps: kWh,
        /// or minutes until the given moment.
        /// </summary>
        public Decimal DeliveredUntil(DateTimeOffset At)

            => Limit.Unit == EVTalerCovers.Minutes
                   ? Started is DateTimeOffset started
                         ? (Decimal) Math.Max(0, (At - started).TotalMinutes)
                         : 0m
                   : EnergyWh / 1000m;

    }


    /// <summary>
    /// Charging for EV Taler (concepts/EVTaler.md of WWCP_POI, section 5.6):
    /// what the backend of EV Taler sessions asks of this CSMS, over OCPP 2.1.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Where.</b> An EVSE as the roaming network names it is the one of a
    /// station of the web payment page whose EVSE of OCPI carries that name.
    /// Its one-time password is the station's, as the page checks it: the
    /// station has one WebPaymentsCtrlr for all its EVSEs.
    /// </para>
    /// <para>
    /// <b>Limited to the credit.</b> A charge is started with
    /// RequestStartTransaction, an idToken of the type Central that is the
    /// session's id and names no driver, and a transactionLimit of the
    /// dimension the steps cover: maxEnergy in Wh for kWh, maxTime in seconds
    /// for minutes. Every answer to a TransactionEvent of the charge gives the
    /// limit of now - so that a station keeping to OCPP 2.1's own schema,
    /// which has no limit in RequestStartTransaction, gets it in the answer to
    /// the start, and a limit raised reaches the station with its next event,
    /// which a TriggerMessage asks for at once.
    /// </para>
    /// <para>
    /// <b>Told back.</b> The start, with the signed value of its context
    /// Transaction.Begin; what was delivered, with every event that has a
    /// reading; the end, with the signed value of Transaction.End and why.
    /// </para>
    /// <para>
    /// <b>OCPP 2.1 only.</b> OCPP 1.6 has no limit of a transaction: its
    /// stations take no EV Taler. The charges are kept in memory, as the
    /// backend keeps its sessions (concepts/EVTaler.md, 11, point 10).
    /// </para>
    /// </remarks>
    public partial class CSMS : IEVTalerChargingControl
    {

        #region Data

        /// <summary>
        /// The charges paid for with EV Taler, by their sessions.
        /// </summary>
        private readonly ConcurrentDictionary<String, EVTalerCharge>  evTalerCharges  = new (StringComparer.Ordinal);

        /// <summary>
        /// What every change of an EV Taler charge is made under.
        /// </summary>
        private readonly Lock                                         evTalerLock     = new ();

        #endregion

        #region Properties

        /// <summary>
        /// The charges paid for with EV Taler that did not end yet.
        /// </summary>
        public IEnumerable<EVTalerCharge> EVTalerCharges
            => evTalerCharges.Values;

        #endregion


        #region (private) BuildEVTalerCharging()

        /// <summary>
        /// Give the limit of an EV Taler charge in every answer to its
        /// TransactionEvents.
        /// </summary>
        private void BuildEVTalerCharging()
        {
            csms01.TransactionEventLimits = EVTalerLimitFor;
        }

        #endregion

        #region (private) EVTalerEVSE(EVSE)

        /// <summary>
        /// The station of the web payment page and the number of its EVSE that
        /// the roaming network names so - or null where there is none.
        /// </summary>
        private (WebPaymentStation Station, UInt16 EVSEId)? EVTalerEVSE(EVSE_Id EVSE)
        {

            var name = EVSE.ToString();

            foreach (var station in webPayments.StationsOrNone)
                foreach (var (stationName, evseId) in evseStatuses.Keys)
                {

                    if (stationName != station.Station.ToString())
                        continue;

                    var (_, evse) = WhereItStands(station.Station, evseId);

                    if (evse?.EVSEId is not null &&
                        String.Equals(evse.EVSEId.ToString(), name, StringComparison.OrdinalIgnoreCase))
                    {
                        return (station, evseId);
                    }

                }

            return null;

        }

        #endregion

        #region (private) WhyEVTalerCannotStartAt(Station, EVSEId)

        /// <summary>
        /// Why no EV Taler charge can start at the EVSE now - or null.
        /// </summary>
        private String? WhyEVTalerCannotStartAt(WebPaymentStation  Station,
                                                UInt16             EVSEId)
        {

            var station = Station.Station.ToString();

            if (!IsConnected(station))
                return $"The station of the EVSE is not connected.";

            if (SpeaksOCPP16(Station.Station))
                return $"The station of the EVSE speaks OCPP 1.6, which limits no transaction.";

            if (EVTalerChargeAt(station, EVSEId) is not null)
                return $"An EV Taler session charges at the EVSE.";

            if (SessionHolding(station, EVSEId) is not null)
                return $"Somebody pays for a charge at the EVSE on the web payment page.";

            if (!evseStatuses.TryGetValue((station, EVSEId), out var status))
                return $"The station did not say how the EVSE stands.";

            if (status == StatusType.CHARGING || status == StatusType.BLOCKED)
                return $"Somebody charges at the EVSE.";

            if (status == StatusType.RESERVED)
                return $"The EVSE is reserved.";

            if (status != StatusType.AVAILABLE)
                return $"The EVSE is out of order.";

            return null;

        }

        #endregion

        #region (private) EVTalerChargeAt(Station, EVSEId) / EVTalerChargeOf(Request)

        /// <summary>
        /// The EV Taler charge at the EVSE, where there is one.
        /// </summary>
        private EVTalerCharge? EVTalerChargeAt(String  Station,
                                               UInt16  EVSEId)

            => evTalerCharges.Values.FirstOrDefault(charge => !charge.Ended                &&
                                                              charge.Station == Station   &&
                                                              charge.EVSEId  == EVSEId);

        /// <summary>
        /// The EV Taler charge a TransactionEvent is of, where it is of one:
        /// by its transaction, or by the id of the start that began it.
        /// </summary>
        private EVTalerCharge? EVTalerChargeOf(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            if (evTalerCharges.IsEmpty)
                return null;

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Request.TransactionInfo.Id.ToString();
            var remoteStartId  = Request.TransactionInfo.RemoteStartId;

            return evTalerCharges.Values.FirstOrDefault(charge => !charge.Ended && charge.Station == station &&
                                                                  (charge.TransactionId == transactionId ||
                                                                   (remoteStartId.HasValue && charge.RemoteStartId == remoteStartId.Value.Value)));

        }

        #endregion

        #region IsEVTalerToken(Station, IdToken)

        /// <summary>
        /// Whether the given token is the one an EV Taler charge was started
        /// with at the given station: an Authorize of it is to be told it is
        /// good.
        /// </summary>
        public Boolean IsEVTalerToken(String  Station,
                                      String  IdToken)

            => evTalerCharges.Values.Any(charge => !charge.Ended               &&
                                                   charge.Station == Station  &&
                                                   CryptographicOperations.FixedTimeEquals(
                                                       Encoding.UTF8.GetBytes(charge.SessionId),
                                                       Encoding.UTF8.GetBytes(IdToken)
                                                   ));

        #endregion


        #region IEVTalerChargingControl

        #region WebPaymentsOf(EVSEId, CancellationToken)

        /// <summary>
        /// The web payments of the EVSE: those of its station, as the page
        /// checks its codes - null where it is no EVSE of the page.
        /// </summary>
        public Task<EVTalerWebPayments?> WebPaymentsOf(EVSE_Id       EVSEId,
                                                       CancellationToken  CancellationToken)

            => Task.FromResult(
                   EVTalerEVSE(EVSEId) is (WebPaymentStation station, _)
                       ? new EVTalerWebPayments(station.SharedSecret,
                                                station.Validity,
                                                station.Length)
                       : null
               );

        #endregion

        #region WhyNotStart(EVSEId, CancellationToken)

        /// <summary>
        /// Why the EVSE takes no EV Taler charge now - null when it does.
        /// </summary>
        public Task<String?> WhyNotStart(EVSE_Id       EVSEId,
                                         CancellationToken  CancellationToken)

            => Task.FromResult(
                   EVTalerEVSE(EVSEId) is (WebPaymentStation station, UInt16 evseId)
                       ? WhyEVTalerCannotStartAt(station, evseId)
                       : $"The EVSE '{EVSEId}' is none of the web payment page of this CSMS."
               );

        #endregion

        #region Start(EVSEId, SessionId, Limit, Events, CancellationToken)

        /// <summary>
        /// Start charging at the EVSE for the session, limited to the credit:
        /// null when the station accepted, else why not.
        /// </summary>
        public async Task<String?> Start(EVSE_Id            EVSEId,
                                         String                  SessionId,
                                         EVTalerChargingLimit    Limit,
                                         IEVTalerChargingEvents  Events,
                                         CancellationToken       CancellationToken)
        {

            if (EVTalerEVSE(EVSEId) is not (WebPaymentStation station, UInt16 evseId))
                return $"The EVSE '{EVSEId}' is none of the web payment page of this CSMS.";

            var limits = LimitsOf(Limit);

            if (limits is null)
                return $"A limit of {Limit} is none of OCPP 2.1.";

            EVTalerCharge charge;

            lock (evTalerLock)
            {

                if (WhyEVTalerCannotStartAt(station, evseId) is String why)
                    return why;

                if (evTalerCharges.ContainsKey(SessionId))
                    return $"The session '{SessionId}' charges already.";

                charge = new EVTalerCharge(SessionId,
                                           station.Station.ToString(),
                                           evseId,
                                           EVSEId,
                                           (UInt64) RandomNumberGenerator.GetInt32(1, Int32.MaxValue),
                                           Limit,
                                           Events);

                evTalerCharges[SessionId] = charge;

            }

            try
            {

                var response = await csms01.OCPP.OUT.RequestStartTransaction(
                                         new OCPPv2_1_CSMS.RequestStartTransactionRequest(
                                             SourceRouting.To(station.Station),
                                             OCPPv2_1.RemoteStart_Id.Parse(charge.RemoteStartId),
                                             new OCPPv2_1.IdToken(SessionId, OCPPv2_1.IdTokenType.Central),
                                             OCPPv2_1.EVSE_Id.Parse(evseId),
                                             TransactionLimits:  limits,
                                             RequestTimeout:     WebPaymentRequestTimeout,
                                             NetworkPath:        FromThisCSMS
                                         )
                                     );

                var why = response.Result.ResultCode != OCPPResultCode.OK
                              ? WhyNot(response.Result) + "."
                              : response.Status != OCPPv2_1.RequestStartStopStatus.Accepted
                                    ? $"The station answered {response.Status}."
                                    : null;

                if (why is null)
                {

                    lock (evTalerLock)
                        charge.TransactionId ??= response.TransactionId?.ToString();

                    Log.Info($"An EV Taler charge started at the EVSE {evseId} of {station}, limited to {Limit}.", "evtaler", "ocpp");

                    return null;

                }

                evTalerCharges.TryRemove(SessionId, out _);

                Log.Notice($"The station {station.Station} did not start an EV Taler charge at its EVSE {evseId}: {why}", "evtaler", "ocpp");

                return why;

            }
            catch (Exception e)
            {
                evTalerCharges.TryRemove(SessionId, out _);
                return $"The station could not be asked to start: {e.Message}";
            }

        }

        #endregion

        #region RaiseLimit(SessionId, Limit, CancellationToken)

        /// <summary>
        /// Raise the limit of the charge: given in the answer to its next
        /// TransactionEvent, which is asked for at once.
        /// </summary>
        public async Task RaiseLimit(String                SessionId,
                                     EVTalerChargingLimit  Limit,
                                     CancellationToken     CancellationToken)
        {

            if (!evTalerCharges.TryGetValue(SessionId, out var charge) || charge.Ended)
                return;

            lock (evTalerLock)
                charge.Limit = Limit;

            Log.Info($"The EV Taler charge at the EVSE {charge.EVSEId} of {charge.Station} is limited to {Limit} now.", "evtaler", "ocpp");

            if (!IsConnected(charge.Station))
                return;

            // Not needed, and not counted on: the next event of the charge
            // takes the limit with its answer all the same.
            try
            {
                await csms01.OCPP.OUT.TriggerMessage(
                          new OCPPv2_1_CSMS.TriggerMessageRequest(
                              SourceRouting.To(NetworkingNode_Id.Parse(charge.Station)),
                              OCPPv2_1.MessageTrigger.TransactionEvent,
                              new OCPPv2_1.EVSE(OCPPv2_1.EVSE_Id.Parse(charge.EVSEId)),
                              RequestTimeout:  WebPaymentRequestTimeout,
                              NetworkPath:     FromThisCSMS
                          )
                      );
            }
            catch (Exception e)
            {
                Log.Debug($"The station {charge.Station} could not be asked for a TransactionEvent of its EVSE {charge.EVSEId}: {e.Message}", "evtaler", "ocpp");
            }

        }

        #endregion

        #region Stop(SessionId, CancellationToken)

        /// <summary>
        /// Stop the charge: its end is told as every other end - at once where
        /// the station named its transaction, with its first event otherwise.
        /// </summary>
        public async Task Stop(String             SessionId,
                               CancellationToken  CancellationToken)
        {

            if (!evTalerCharges.TryGetValue(SessionId, out var charge) || charge.Ended)
                return;

            String? transactionId;

            lock (evTalerLock)
            {
                charge.StopAsked  = true;
                transactionId     = charge.TransactionId;
            }

            if (transactionId is not null)
                await StopEVTalerCharge(charge, transactionId, CancellationToken);

        }

        #endregion

        #endregion


        #region (private) StopEVTalerCharge(Charge, TransactionId, CancellationToken)

        private async Task StopEVTalerCharge(EVTalerCharge      Charge,
                                             String             TransactionId,
                                             CancellationToken  CancellationToken)
        {

            try
            {

                var response = await csms01.OCPP.OUT.RequestStopTransaction(
                                         new OCPPv2_1_CSMS.RequestStopTransactionRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(Charge.Station)),
                                             OCPPv2_1.Transaction_Id.Parse(TransactionId),
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode != OCPPResultCode.OK || response.Status != OCPPv2_1.RequestStartStopStatus.Accepted)
                    Log.Notice($"The station {Charge.Station} did not stop the EV Taler charge at its EVSE {Charge.EVSEId}: " +
                               (response.Result.ResultCode != OCPPResultCode.OK ? WhyNot(response.Result) : response.Status.ToString()) + ".",
                               "evtaler", "ocpp");

            }
            catch (Exception e)
            {
                Log.Notice($"The station {Charge.Station} could not be asked to stop the EV Taler charge at its EVSE {Charge.EVSEId}: {e.Message}", "evtaler", "ocpp");
            }

        }

        #endregion

        #region (private) EVTalerLimitFor(Request)

        /// <summary>
        /// The limit the answer to a TransactionEvent of an EV Taler charge
        /// gives: the credit of now. None for every other transaction, and for
        /// the end.
        /// </summary>
        private OCPPv2_1.TransactionLimits? EVTalerLimitFor(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            if (Request.EventType == OCPPv2_1.TransactionEvents.Ended)
                return null;

            lock (evTalerLock)
                return EVTalerChargeOf(Request) is EVTalerCharge charge
                           ? LimitsOf(charge.Limit)
                           : null;

        }

        #endregion

        #region (private) TransactionEventOfEVTaler(Request)

        /// <summary>
        /// A TransactionEvent, answered: where it is of an EV Taler charge,
        /// what the backend is to be told - its start, what was delivered,
        /// its end.
        /// </summary>
        private async Task TransactionEventOfEVTaler(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            EVTalerCharge?             charge;
            Boolean                    startTold  = false;
            Boolean                    ended      = false;
            Boolean                    stopNow    = false;
            EVTalerSignedMeterValue?   startValue = null;
            EVTalerSignedMeterValue?   endValue   = null;
            Decimal                    delivered;

            lock (evTalerLock)
            {

                charge = EVTalerChargeOf(Request);

                if (charge is null)
                    return;

                var transactionId = Request.TransactionInfo.Id.ToString();

                if (charge.TransactionId is null)
                {
                    charge.TransactionId  = transactionId;
                    stopNow               = charge.StopAsked;
                }

                // The start, at its first event - and its signed value with it,
                // or in the event that brings it later (SignedDataReceived).
                if (charge.Started is null)
                {
                    charge.Started  = Request.Timestamp;
                    startTold       = true;
                }

                if (!charge.StartValueTold &&
                    SignedValueOf(Request, OCPPv2_1.ReadingContext.TransactionBegin) is EVTalerSignedMeterValue signedStart)
                {
                    charge.StartValueTold  = true;
                    startTold              = true;
                    startValue             = signedStart;
                }

                foreach (var (_, wh) in EnergyReadingsOf(Request))
                {
                    charge.MeterStartWh ??= wh;
                    charge.EnergyWh       = Math.Max(charge.EnergyWh, wh - charge.MeterStartWh.Value);
                }

                delivered = charge.DeliveredUntil(Request.Timestamp);

                if (Request.EventType == OCPPv2_1.TransactionEvents.Ended)
                {
                    charge.Ended  = true;
                    ended         = true;
                    endValue      = SignedValueOf(Request, OCPPv2_1.ReadingContext.TransactionEnd);
                    evTalerCharges.TryRemove(charge.SessionId, out _);
                }

            }

            try
            {

                if (startTold)
                    await charge.Events.Started(charge.SessionId, startValue);

                await charge.Events.Delivered(charge.SessionId, delivered);

                if (ended)
                {

                    var reason = EVTalerStopReasonOf(Request.TransactionInfo.StoppedReason, charge.StopAsked);

                    Log.Info($"The EV Taler charge at the EVSE {charge.EVSEId} of {charge.Station} ended ({reason}): {charge.EnergyWh / 1000m:0.###} kWh.", "evtaler", "ocpp");

                    await charge.Events.Ended(charge.SessionId, endValue, reason);

                }

            }
            catch (Exception e)
            {
                Log.Warning($"The backend of EV Taler could not be told of the charge at the EVSE {charge.EVSEId} of {charge.Station}: {e.Message}", "evtaler");
            }

            // Asked to stop before the station named the transaction. Not
            // awaited: the station's answer comes over the connection whose
            // message is being handled here.
            if (stopNow && !ended)
                _ = Task.Run(() => StopEVTalerCharge(charge, charge.TransactionId!, CancellationToken.None));

        }

        #endregion

        #region (private static) LimitsOf(Limit)

        /// <summary>
        /// The transactionLimit of OCPP 2.1 a credit is: maxEnergy for kWh,
        /// maxTime for minutes - null for any other unit.
        /// </summary>
        private static OCPPv2_1.TransactionLimits? LimitsOf(EVTalerChargingLimit Limit)

            => Limit.MaxEnergyWh is Decimal wh
                   ? new OCPPv2_1.TransactionLimits(MaxEnergy: WattHour.FromWh(wh))
                   : Limit.MaxTimeSeconds is Decimal seconds
                         ? new OCPPv2_1.TransactionLimits(MaxTime: TimeSpan.FromSeconds((Double) seconds))
                         : null;

        #endregion

        #region (private static) SignedValueOf(Request, Context)

        /// <summary>
        /// The signed meter value of the given context in a TransactionEvent,
        /// as the station sent it - null where there is none.
        /// </summary>
        private static EVTalerSignedMeterValue? SignedValueOf(OCPPv2_1.CS.TransactionEventRequest  Request,
                                                              OCPPv2_1.ReadingContext               Context)
        {

            foreach (var meterValue in Request.MeterValues)
                foreach (var sampled in meterValue.SampledValues)
                    if (sampled.SignedMeterValue is OCPPv2_1.SignedMeterValue signed &&
                        (sampled.Context ?? OCPPv2_1.ReadingContext.SamplePeriodic) == Context)
                    {
                        return new EVTalerSignedMeterValue(signed.SignedMeterData,
                                                           signed.EncodingMethod,
                                                           signed.SigningMethod,
                                                           signed.PublicKey);
                    }

            return null;

        }

        #endregion

        #region (private static) EVTalerStopReasonOf(StoppedReason, StopAsked)

        /// <summary>
        /// Why an EV Taler charge ended, in the words of EV Taler: at its
        /// limit, by the vehicle, by the driver - at the station or through
        /// the backend -, or else by the operator.
        /// </summary>
        private static String EVTalerStopReasonOf(OCPPv2_1.StopTransactionReason?  StoppedReason,
                                                  Boolean                          StopAsked)
        {

            if (StoppedReason == OCPPv2_1.StopTransactionReason.EnergyLimitReached ||
                StoppedReason == OCPPv2_1.StopTransactionReason.TimeLimitReached   ||
                StoppedReason == OCPPv2_1.StopTransactionReason.SOCLimitReached)
                return EVTalerStopReasons.Limit;

            if (StoppedReason == OCPPv2_1.StopTransactionReason.EVDisconnected ||
                StoppedReason == OCPPv2_1.StopTransactionReason.StoppedByEV)
                return EVTalerStopReasons.Vehicle;

            if (StoppedReason == OCPPv2_1.StopTransactionReason.Local)
                return EVTalerStopReasons.Driver;

            return StopAsked
                       ? EVTalerStopReasons.Driver
                       : EVTalerStopReasons.Operator;

        }

        #endregion

    }

}
