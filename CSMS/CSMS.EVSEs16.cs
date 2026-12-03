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

using OCPPv1_6       = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv1_6_CS    = cloud.charging.open.protocols.OCPPv1_6.CS;
using OCPPv2_1       = cloud.charging.open.protocols.OCPPv2_1;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The EVSEs of the charging stations of OCPP 1.6, as those of OCPP 2.1
    /// are (CSMS.EVSEs.cs): what a StatusNotification says of a connector is
    /// the status of an EVSE, and a connector a partner asks to have unlocked
    /// is an UnlockConnector to the station.
    /// </summary>
    /// <remarks>
    /// OCPP 1.6 knows no EVSEs, only connectors, counted from 1 - and the
    /// connector 0, which is the station as a whole. A connector of OCPP 1.6
    /// is a place to charge at, which is what an EVSE of OCPI is: the
    /// connector <c>n</c> of a station of OCPP 1.6 is its EVSE <c>n</c>, with
    /// the one connector 1, as a station of OCPP 2.1 with one connector per
    /// EVSE says it.
    /// </remarks>
    public partial class CSMS
    {

        #region (private) BuildEVSEStatus16()

        /// <summary>
        /// Have the StatusNotifications of the charging stations of OCPP 1.6
        /// passed on to the EVSEs of the locations they stand at - once they
        /// were answered, for the reason those of OCPP 2.1 are.
        /// </summary>
        private void BuildEVSEStatus16()
        {

            csms16.OCPP.OUT.OnStatusNotificationResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                // The connector 0 is the station as a whole, and no EVSE.
                if (request.ConnectorId.Value is > 0 and <= UInt16.MaxValue)
                    _ = EVSEStatusChangedAsync(
                            request.NetworkPath.Source,
                            (UInt16) request.ConnectorId.Value,
                            1,
                            OCPIStatusOf(request.Status)
                        );

                return Task.CompletedTask;

            };

        }

        #endregion

        #region (static) OCPIStatusOf(ChargePointStatus)

        /// <summary>
        /// How a connector stands in the words of OCPI, from how a station says
        /// it in OCPP 1.6: Available is AVAILABLE; Preparing, Charging,
        /// SuspendedEV, SuspendedEVSE and Finishing - somebody is plugged in -
        /// CHARGING, as Occupied of OCPP 2.1 is; Reserved RESERVED, Unavailable
        /// INOPERATIVE, Faulted OUTOFORDER - and anything else UNKNOWN.
        /// </summary>
        /// <param name="Status">How the station says the connector stands.</param>
        public static StatusType OCPIStatusOf(OCPPv1_6.ChargePointStatus Status)

            => Status switch {
                   OCPPv1_6.ChargePointStatus.Available      => StatusType.AVAILABLE,
                   OCPPv1_6.ChargePointStatus.Preparing      or
                   OCPPv1_6.ChargePointStatus.Charging       or
                   OCPPv1_6.ChargePointStatus.SuspendedEV    or
                   OCPPv1_6.ChargePointStatus.SuspendedEVSE  or
                   OCPPv1_6.ChargePointStatus.Finishing      => StatusType.CHARGING,
                   OCPPv1_6.ChargePointStatus.Reserved       => StatusType.RESERVED,
                   OCPPv1_6.ChargePointStatus.Unavailable    => StatusType.INOPERATIVE,
                   OCPPv1_6.ChargePointStatus.Faulted        => StatusType.OUTOFORDER,
                   _                                         => StatusType.UNKNOWN
               };

        #endregion

        #region (private static) WhyNot(Result)

        /// <summary>
        /// Why a request of OCPP 1.6 was not answered, for the log.
        /// </summary>
        private static String WhyNot(OCPPv1_6.Result Result)

            => String.IsNullOrWhiteSpace(Result.Description)
                   ? Result.ResultCode.ToString()
                   : $"{Result.ResultCode}: {Result.Description}";

        #endregion

        #region SpeaksOCPP16(Station)

        /// <summary>
        /// Whether the given charging station is connected in OCPP 1.6: over a
        /// WebSocket the station port handed to the node of OCPP 1.6, or over
        /// SSH in OCPP 1.6.
        /// </summary>
        /// <param name="Station">The charging station, by the name it connects under.</param>
        public Boolean SpeaksOCPP16(NetworkingNode_Id Station)

            => (ocppWebSocketServer16?.WebSocketConnections.Any(connection => StationOn(connection) == Station.ToString()) ?? false) ||
               (ocppOverSSHServed && (ocppSshServer16?.ConnectedNetworkingNodeIds.Contains(Station) ?? false));

        #endregion

        #region (private) UnlockConnector16Async(Station, ConnectorId, CancellationToken)

        /// <summary>
        /// Ask a charging station of OCPP 1.6 to let go of the cable at a
        /// connector: an UnlockConnector of OCPP 1.6, its answer in the words
        /// of OCPP 2.1 - and in its own, where OCPP 2.1 has none for it
        /// (NotSupported).
        /// </summary>
        private async Task<(OCPPv2_1.UnlockStatus? Status, String? Why, Boolean TimedOut, String? Answer)> UnlockConnector16Async(NetworkingNode_Id  Station,
                                                                                                                                   UInt16             ConnectorId,
                                                                                                                                   CancellationToken  CancellationToken)
        {

            try
            {

                var response = await csms16.OCPP.OUT.UnlockConnector(
                                         new OCPPv1_6_CS.UnlockConnectorRequest(
                                             SourceRouting.To(Station),
                                             OCPPv1_6.Connector_Id.Parse(ConnectorId),
                                             RequestTimeout:     UnlockConnectorTimeout,
                                             NetworkPath:        FromThisCSMS,
                                             CancellationToken:  CancellationToken
                                         )
                                     );

                if (response.Result.ResultCode != OCPPResultCode.OK)
                    return (null, WhyNot(response.Result), response.Result.ResultCode == OCPPResultCode.Timeout, null);

                return response.Status switch {
                           OCPPv1_6.UnlockStatus.Unlocked      => (OCPPv2_1.UnlockStatus.Unlocked,      null, false, "Unlocked"),
                           OCPPv1_6.UnlockStatus.UnlockFailed  => (OCPPv2_1.UnlockStatus.UnlockFailed,  null, false, "UnlockFailed"),
                           OCPPv1_6.UnlockStatus.NotSupported  => (OCPPv2_1.UnlockStatus.UnlockFailed,  null, false, "NotSupported"),
                           var other                           => (OCPPv2_1.UnlockStatus.UnlockFailed,  null, false, other.ToString())
                       };

            }
            catch (Exception e)
            {
                return (null, e.Message, e is TimeoutException or OperationCanceledException, null);
            }

        }

        #endregion

    }

}
