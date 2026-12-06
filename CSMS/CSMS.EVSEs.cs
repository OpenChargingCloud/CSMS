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

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using OCPPv2_1      = cloud.charging.open.protocols.OCPPv2_1;
using OCPPv2_1_CSMS = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The EVSEs of the charging stations, as the roaming partners see them:
    /// how a station says its connectors stand - a StatusNotification of OCPP
    /// 2.1 - turned into the status of an EVSE of the location the station
    /// stands at, and a connector a partner asks to have unlocked turned into
    /// an UnlockConnector to the station.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>What an EVSE of OCPI is here.</b> A location is told which stations
    /// stand there when it is published (see LocationSpec.Stations). The EVSE
    /// <c>n</c> of such a station is the EVSE of the location with the uid
    /// <c>"{station}-{n}"</c>, made the first time the station says how it
    /// stands, with a connector for each connector of OCPP the station names.
    /// What a partner is shown of it is up to the version of OCPI the location
    /// is published on: see OCPIVersion.KeepsStations.
    /// </para>
    /// <para>
    /// <b>In the order the stations said it.</b> A station tells how its EVSEs
    /// stand one connector at a time, and twice in a second where something
    /// changes quickly. What it said is answered at once, and passed on to the
    /// versions of OCPI one after the other, in the order it came: a partner
    /// that was told CHARGING and then AVAILABLE is not left believing the
    /// first, because the second overtook it on its way.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// How long a charging station is given to answer an UnlockConnector:
        /// less than an EMSP waits for the result of its command.
        /// </summary>
        public static readonly TimeSpan  UnlockConnectorTimeout  = TimeSpan.FromSeconds(30);

        /// <summary>
        /// What the stations said of their EVSEs and was not passed on yet:
        /// the last of them, which the next waits for.
        /// </summary>
        private          Task    evseStatusQueue      = Task.CompletedTask;
        private readonly Object  evseStatusQueueLock  = new ();

        #endregion


        #region (private) BuildEVSEStatus()

        /// <summary>
        /// Have the StatusNotifications of the charging stations passed on to
        /// the EVSEs of the locations they stand at.
        /// </summary>
        /// <remarks>
        /// Once it was answered, and not when it came in: a StatusNotification
        /// a station sent in the name of another is dropped before then (see
        /// CSMS.SenderGate.cs), and what it said is nothing a partner is told.
        /// </remarks>
        private void BuildEVSEStatus()
        {

            csms01.OCPP.OUT.OnStatusNotificationResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                _ = EVSEStatusChangedAsync(
                        request.NetworkPath.Source,
                        request.EVSEId.Value,
                        request.ConnectorId.Value,
                        OCPIStatusOf(request.ConnectorStatus)
                    );

                return Task.CompletedTask;

            };

            BuildEVSEStatus16();

        }

        #endregion

        #region (static) OCPIStatusOf(ConnectorStatus)

        /// <summary>
        /// How a connector stands in the words of OCPI, from how a station says
        /// it in OCPP 2.1: Available is AVAILABLE, Occupied CHARGING, Reserved
        /// RESERVED, Unavailable INOPERATIVE, Faulted OUTOFORDER - and anything
        /// else UNKNOWN.
        /// </summary>
        /// <remarks>
        /// Occupied says that somebody is plugged in, not that energy flows:
        /// CHARGING is the nearest OCPI has, and what a driver looking for a
        /// free EVSE has to be told.
        /// </remarks>
        /// <param name="ConnectorStatus">How the station says the connector stands.</param>
        public static StatusType OCPIStatusOf(OCPPv2_1.ConnectorStatus ConnectorStatus)

            => ConnectorStatus == OCPPv2_1.ConnectorStatus.Available    ? StatusType.AVAILABLE
             : ConnectorStatus == OCPPv2_1.ConnectorStatus.Occupied     ? StatusType.CHARGING
             : ConnectorStatus == OCPPv2_1.ConnectorStatus.Reserved     ? StatusType.RESERVED
             : ConnectorStatus == OCPPv2_1.ConnectorStatus.Unavailable  ? StatusType.INOPERATIVE
             : ConnectorStatus == OCPPv2_1.ConnectorStatus.Faulted      ? StatusType.OUTOFORDER
             : StatusType.UNKNOWN;

        #endregion

        #region EVSEStatusChangedAsync(Station, EVSEId, ConnectorId, Status)

        /// <summary>
        /// A connector of an EVSE of a charging station stands otherwise now:
        /// every version of OCPI is told, after whatever a station said before,
        /// and changes the EVSE of the location the station stands at - and
        /// tells its roaming partners.
        /// </summary>
        /// <remarks>
        /// What a StatusNotification of a station comes to; called by itself
        /// for each one this CSMS answered. Nothing that goes wrong here is
        /// thrown: it is a line in the log.
        /// </remarks>
        /// <param name="Station">The charging station, by the name it connects under.</param>
        /// <param name="EVSEId">The EVSE of the station, as OCPP counts them: from 1.</param>
        /// <param name="ConnectorId">The connector of that EVSE, as OCPP counts them: from 1.</param>
        /// <param name="Status">How it stands, in the words of OCPI.</param>
        /// <returns>Done when every version has passed it on.</returns>
        public Task EVSEStatusChangedAsync(NetworkingNode_Id  Station,
                                           UInt16             EVSEId,
                                           Byte               ConnectorId,
                                           StatusType         Status)
        {

            // For the payment page, at once and whatever OCPI makes of it.
            RememberEVSEStatus(Station, EVSEId, Status);

            lock (evseStatusQueueLock)
            {

                evseStatusQueue = evseStatusQueue.ContinueWith(
                                      async _ => {

                                          foreach (var version in ocpiVersions.Where(version => version.KeepsStations))
                                          {
                                              try
                                              {
                                                  await version.EVSEStatusChanged(Station, EVSEId, ConnectorId, Status);
                                              }
                                              catch (Exception e)
                                              {
                                                  Log.Warning($"How the EVSE {EVSEId} of '{Station}' stands could not be passed on to OCPI {version.Label}: {e.Message}", "ocpi", "locations", "station");
                                              }
                                          }

                                      },
                                      TaskScheduler.Default
                                  ).Unwrap();

                return evseStatusQueue;

            }

        }

        #endregion

        #region UnlockConnectorAsync(Station, EVSEId, ConnectorId, CancellationToken = default)

        /// <summary>
        /// Ask a charging station to let go of the cable at a connector: an
        /// UnlockConnector of OCPP 2.1 - or of OCPP 1.6, where the station
        /// speaks that, for its connector of the number of the EVSE (see
        /// CSMS.EVSEs16.cs).
        /// </summary>
        /// <param name="Station">The charging station, by the name it connects under.</param>
        /// <param name="EVSEId">The EVSE of the station, as OCPP counts them: from 1.</param>
        /// <param name="ConnectorId">The connector of that EVSE, as OCPP counts them: from 1.</param>
        /// <param name="CancellationToken">A token to cancel the request.</param>
        /// <returns>What the station answered, and in its own words; or, where it did not, why not - and whether it was because it took too long.</returns>
        public async Task<(OCPPv2_1.UnlockStatus? Status, String? Why, Boolean TimedOut, String? Answer)> UnlockConnectorAsync(NetworkingNode_Id  Station,
                                                                                                                                 UInt16             EVSEId,
                                                                                                                                 Byte               ConnectorId,
                                                                                                                                 CancellationToken  CancellationToken   = default)
        {

            if (SpeaksOCPP16(Station))
                return await UnlockConnector16Async(Station, EVSEId, CancellationToken);

            try
            {

                var response = await csms01.OCPP.OUT.UnlockConnector(
                                         new OCPPv2_1_CSMS.UnlockConnectorRequest(
                                             SourceRouting.To(Station),
                                             OCPPv2_1.EVSE_Id.     Parse(EVSEId),
                                             OCPPv2_1.Connector_Id.Parse(ConnectorId),
                                             RequestTimeout:     UnlockConnectorTimeout,
                                             NetworkPath:        FromThisCSMS,
                                             CancellationToken:  CancellationToken
                                         )
                                     );

                return response.Result.ResultCode == OCPPResultCode.OK
                           ? (response.Status, null,                     false,                                                  response.Status.ToString())
                           : (null,            WhyNot(response.Result),  response.Result.ResultCode == OCPPResultCode.Timeout,  null);

            }
            catch (Exception e)
            {
                return (null, e.Message, e is TimeoutException or OperationCanceledException, null);
            }

        }

        #endregion

    }

}
