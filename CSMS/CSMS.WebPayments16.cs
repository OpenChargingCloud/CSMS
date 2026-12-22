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

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.WebPayments;

using OCPPv1_6       = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv1_6_CS    = cloud.charging.open.protocols.OCPPv1_6.CS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The payment page for the charging stations of OCPP 1.6, as for those
    /// of OCPP 2.1 (CSMS.WebPayments.Charging.cs): the same session, started
    /// with a RemoteStartTransaction, followed by StartTransaction,
    /// MeterValues, StatusNotification and StopTransaction, ended with a
    /// RemoteStopTransaction - and told of with the vendor DataTransfers
    /// NotifyWebPaymentStarted and NotifyWebPaymentFailed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The connector is the EVSE.</b> As everywhere else in the CSMS
    /// (CSMS.EVSEs16.cs): the connector <c>n</c> of a station of OCPP 1.6 is
    /// its EVSE <c>n</c>.
    /// </para>
    /// <para>
    /// <b>The CSMS names the transaction.</b> A RemoteStartTransaction is
    /// answered without one; the StartTransaction that follows it carries
    /// the token the session made, at the connector it was paid for, and its
    /// answer the id the CSMS gave it. From then on the session is known by
    /// that id.
    /// </para>
    /// <para>
    /// <b>No limit of the station's own.</b> OCPP 1.6 cannot tell a station
    /// to stop at a price; the CSMS stops the charge once it cost what was
    /// held, as it does with a station of OCPP 2.1 that does not listen.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region (private) BuildWebPaymentTransactions16()

        /// <summary>
        /// Follow the transactions of the stations of OCPP 1.6, once their
        /// messages were answered.
        /// </summary>
        private void BuildWebPaymentTransactions16()
        {

            csms16.OCPP.OUT.OnStartTransactionResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (paySessions.IsEmpty)
                    return Task.CompletedTask;

                StartTransactionOfAWebPayment(request, response);

                return Task.CompletedTask;

            };

            csms16.OCPP.OUT.OnMeterValuesResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (paySessions.IsEmpty)
                    return Task.CompletedTask;

                return MeterValuesOfAWebPayment(request);

            };

            csms16.OCPP.OUT.OnStatusNotificationResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (paySessions.IsEmpty)
                    return Task.CompletedTask;

                return StatusNotificationOfAWebPayment(request);

            };

            csms16.OCPP.OUT.OnStopTransactionResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (paySessions.IsEmpty)
                    return Task.CompletedTask;

                return StopTransactionOfAWebPayment(request);

            };

        }

        #endregion


        #region (private) StartTransactionOfAWebPayment(Request, Response)

        /// <summary>
        /// A StartTransaction of OCPP 1.6: where it carries the token of a
        /// session about to start, at the connector it was paid for, the
        /// charge began - under the id the CSMS answered with.
        /// </summary>
        private void StartTransactionOfAWebPayment(OCPPv1_6.CP.StartTransactionRequest  Request,
                                                   OCPPv1_6.CS.StartTransactionResponse Response)
        {

            var station  = Request.NetworkPath.Source.ToString();
            var idTag    = Request.IdTag.ToString();

            lock (payLock)
            {

                var session = paySessions.Values.FirstOrDefault(candidate =>
                                  candidate.Station  == station                       &&
                                  candidate.State    == WebPaymentState.Starting      &&
                                  candidate.EVSEId   == Request.ConnectorId.Value     &&
                                  candidate.IdToken  == idTag);

                if (session is null)
                    return;

                session.TransactionId = Response.TransactionId.ToString();

                Progressed(session,
                           Request.StartTimestamp,
                           [ (Request.StartTimestamp, Request.MeterStart.Value) ],
                           Charging: null);

                SaveWebPayments();

            }

        }

        #endregion

        #region (private) MeterValuesOfAWebPayment(Request)

        /// <summary>
        /// MeterValues of OCPP 1.6: the readings of a charge paid for - by its
        /// transaction, or by its connector where the station did not say.
        /// </summary>
        private Task MeterValuesOfAWebPayment(OCPPv1_6.CP.MeterValuesRequest Request)
        {

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Request.TransactionId?.ToString();

            WebPaymentSession? tooMuch = null;

            lock (payLock)
            {

                var session = RunningSession16(station, transactionId, Request.ConnectorId.Value);

                if (session is null)
                    return Task.CompletedTask;

                if (Progressed(session, TimeProvider.GetUtcNow(), EnergyReadingsOf(Request.MeterValues), Charging: null))
                    tooMuch = session;

                SaveWebPayments();

            }

            return AfterwardsOf(tooMuch, null);

        }

        #endregion

        #region (private) StatusNotificationOfAWebPayment(Request)

        /// <summary>
        /// A StatusNotification of OCPP 1.6: whether the car of a charge paid
        /// for takes energy - which OCPP 1.6 says nowhere else. A charge that
        /// cost what was held is stopped here too: parking may cost.
        /// </summary>
        private Task StatusNotificationOfAWebPayment(OCPPv1_6.CP.StatusNotificationRequest Request)
        {

            Boolean? charging = Request.Status switch {
                                    OCPPv1_6.ChargePointStatus.Charging       => true,
                                    OCPPv1_6.ChargePointStatus.SuspendedEV    or
                                    OCPPv1_6.ChargePointStatus.SuspendedEVSE  or
                                    OCPPv1_6.ChargePointStatus.Finishing      => false,
                                    _                                         => null
                                };

            if (charging is null)
                return Task.CompletedTask;

            var station = Request.NetworkPath.Source.ToString();

            WebPaymentSession? tooMuch = null;

            lock (payLock)
            {

                var session = RunningSession16(station, null, Request.ConnectorId.Value);

                if (session is null)
                    return Task.CompletedTask;

                if (Progressed(session, Request.StatusTimestamp ?? TimeProvider.GetUtcNow(), [], charging))
                    tooMuch = session;

                SaveWebPayments();

            }

            return AfterwardsOf(tooMuch, null);

        }

        #endregion

        #region (private) StopTransactionOfAWebPayment(Request)

        /// <summary>
        /// A StopTransaction of OCPP 1.6: a charge paid for ended - with the
        /// last reading of its meter, and whatever else the station kept of it.
        /// </summary>
        private Task StopTransactionOfAWebPayment(OCPPv1_6.CP.StopTransactionRequest Request)
        {

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Request.TransactionId.ToString();

            WebPaymentSession? ended    = null;
            WebPaymentSession? keyless  = null;

            lock (payLock)
            {

                var session = paySessions.Values.FirstOrDefault(candidate =>
                                  candidate.Station        == station        &&
                                  candidate.TransactionId  == transactionId  &&
                                  candidate.State is WebPaymentState.Starting or WebPaymentState.Charging or WebPaymentState.Stopping &&
                                  !endsAwaitingTheKey.Contains(candidate.Id));

                if (session is null)
                    return Task.CompletedTask;

                Progressed(session,
                           Request.StopTimestamp,
                           EnergyReadingsOf(Request.TransactionData).
                               Append((Request.StopTimestamp, Request.MeterStop.Value)),
                           Charging: null,
                           Ending:   true);

                KeepSigned(session, Request.TransactionData);

                // Signed without its key: settled once it was asked for - see
                // CSMS.MeterKeys.cs.
                if (NeedsTheMetersKey(session))
                {
                    endsAwaitingTheKey.Add(session.Id);
                    session.KeylessEndAt      = Request.StopTimestamp;
                    session.KeylessEndReason  = Request.Reason?.ToString();
                    session.KeylessEndOCPP16  = true;
                    keyless = session;
                }

                else
                {
                    EndedAt(session, Request.StopTimestamp, Request.Reason?.ToString());
                    ended = session;
                }

                SaveWebPayments();

            }

            // Not awaited: the station's answer comes over the connection
            // whose message is being handled here.
            if (keyless is not null)
                _ = Task.Run(() => EndWithTheMetersKey(keyless, Request.StopTimestamp, Request.Reason?.ToString(), OCPP16: true));

            return AfterwardsOf(null, ended);

        }

        #endregion

        #region (private) RunningSession16(Station, TransactionId, ConnectorId)

        /// <summary>
        /// The session of a charge under way at a station of OCPP 1.6: by its
        /// transaction, where the station said it, else by its connector.
        /// Called under the lock.
        /// </summary>
        private WebPaymentSession? RunningSession16(String   Station,
                                                    String?  TransactionId,
                                                    UInt64   ConnectorId)

            => paySessions.Values.FirstOrDefault(candidate =>
                   candidate.Station == Station                                          &&
                   candidate.TransactionId is not null                                  &&
                   candidate.State is WebPaymentState.Charging or WebPaymentState.Stopping &&
                   (TransactionId is not null
                        ? candidate.TransactionId == TransactionId
                        : candidate.EVSEId        == ConnectorId));

        #endregion

        #region (private static) EnergyReadingsOf(MeterValues)

        /// <summary>
        /// The readings of the meter in MeterValues of OCPP 1.6, in Wh, and
        /// when they were taken: the plain ones of the energy taken in, in Wh
        /// or kWh.
        /// </summary>
        private static IEnumerable<(DateTimeOffset At, Decimal Wh)> EnergyReadingsOf(IEnumerable<OCPPv1_6.MeterValue> MeterValues)
        {

            foreach (var meterValue in MeterValues)
                foreach (var sampled in meterValue.SampledValues)
                {

                    if (sampled.Measurand != OCPPv1_6.Measurands.EnergyActiveImportRegister ||
                        sampled.Format    != OCPPv1_6.ValueFormats.Raw                      ||
                        !Decimal.TryParse(sampled.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var value))
                    {
                        continue;
                    }

                    if (sampled.Unit == OCPPv1_6.UnitsOfMeasure.kWh)
                        value *= 1000;

                    else if (sampled.Unit != OCPPv1_6.UnitsOfMeasure.Wh)
                        continue;

                    yield return (meterValue.Timestamp, value);

                }

        }

        #endregion


        #region (private) RemoteStart16(Session) / RemoteStop16(Session)

        /// <summary>
        /// Ask a station of OCPP 1.6 to start the charge paid for, with the
        /// token the session made - and whether it said yes, or why not. Its
        /// answer names no transaction: the StartTransaction that follows does.
        /// </summary>
        private async Task<(Boolean Accepted, String? TransactionId, String Why)> RemoteStart16(WebPaymentSession Session)
        {

            try
            {

                var response = await csms16.OCPP.OUT.RemoteStartTransaction(
                                         new OCPPv1_6_CS.RemoteStartTransactionRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                                             OCPPv1_6.IdToken.Parse(Session.IdToken!),
                                             OCPPv1_6.Connector_Id.Parse(Session.EVSEId),
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode != OCPPResultCode.OK)
                    return (false, null, WhyNot(response.Result) + ".");

                return response.Status == OCPPv1_6.RemoteStartStopStatus.Accepted
                           ? (true,  null, "")
                           : (false, null, response.Status + ".");

            }
            catch (Exception e)
            {
                return (false, null, "it could not be asked: " + e.Message);
            }

        }

        /// <summary>
        /// Ask a station of OCPP 1.6 to end a charge paid for.
        /// </summary>
        private async Task<(Boolean Accepted, String Why)> RemoteStop16(WebPaymentSession Session)
        {

            try
            {

                var response = await csms16.OCPP.OUT.RemoteStopTransaction(
                                         new OCPPv1_6_CS.RemoteStopTransactionRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                                             OCPPv1_6.Transaction_Id.Parse(Session.TransactionId!),
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode != OCPPResultCode.OK)
                    return (false, WhyNot(response.Result) + ".");

                return response.Status == OCPPv1_6.RemoteStartStopStatus.Accepted
                           ? (true,  "")
                           : (false, response.Status + ".");

            }
            catch (Exception e)
            {
                return (false, "it could not be asked: " + e.Message);
            }

        }

        #endregion

        #region (private) NotifyWebPaymentStarted16(Session) / NotifyWebPaymentFailed16(Session, Failure)

        /// <summary>
        /// Tell a station of OCPP 1.6 to keep the connector for a payment
        /// under way, in the vendor DataTransfer of the CSMS - false where it
        /// cannot be reached. One that does not know it (UnknownVendorId,
        /// UnknownMessageId) is no reason to stop, as with OCPP 2.1.
        /// </summary>
        private async Task<Boolean> NotifyWebPaymentStarted16(WebPaymentSession Session)
        {

            try
            {

                var response = await csms16.OCPP.OUT.DataTransfer(
                                         new OCPPv1_6_CS.NotifyWebPaymentStartedRequest(
                                             SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                                             OCPPv1_6.Connector_Id.Parse(Session.EVSEId),
                                             webPayments.Timeout,
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode == OCPPResultCode.OK)
                {

                    if (response.Status != OCPPv1_6.DataTransferStatus.Accepted)
                        Log.Notice($"The station {Session.Station} was told of a payment at its connector {Session.EVSEId}, and answered: {response.Status}.", "webpayment", "ocpp");

                    return true;

                }

                if (response.Result.ResultCode == OCPPResultCode.Timeout)
                    return false;

                Log.Notice($"The station {Session.Station} was told of a payment at its connector {Session.EVSEId}, and answered: {WhyNot(response.Result)}.", "webpayment", "ocpp");

                return IsConnected(Session.Station);

            }
            catch (Exception e)
            {
                Log.Notice($"The station {Session.Station} could not be told of a payment at its connector {Session.EVSEId}: {e.Message}", "webpayment", "ocpp");
                return false;
            }

        }

        /// <summary>
        /// Tell a station of OCPP 1.6 that the payment at a connector failed:
        /// it may give it free again.
        /// </summary>
        private Task NotifyWebPaymentFailed16(WebPaymentSession  Session,
                                              String             Failure)

            => csms16.OCPP.OUT.DataTransfer(
                   new OCPPv1_6_CS.NotifyWebPaymentFailedRequest(
                       SourceRouting.To(NetworkingNode_Id.Parse(Session.Station)),
                       OCPPv1_6.Connector_Id.Parse(Session.EVSEId),
                       I18NString.Create(Failure),
                       RequestTimeout:  WebPaymentRequestTimeout,
                       NetworkPath:     FromThisCSMS
                   )
               );

        #endregion

    }

}
