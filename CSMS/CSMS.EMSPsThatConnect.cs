/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.OCPI.Node;
using cloud.charging.open.protocols.OCPI.Transport;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The EMSPs that connect to this CSMS to speak OCPI over a WebSocket or
    /// over SSH: the message server of OCPI, hosted on the station port.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>One port, as for every subprotocol.</b> The station port listens, and
    /// hands a WebSocket that asks for "ocpi2.2.1" or the like to the server of
    /// OCPI of that version - attached to the networking node of OCPI of this
    /// CSMS, which has no port of its own -, as it hands one of OCPP 1.6 to the
    /// node of OCPP 1.6. Over SSH the subsystem of OCPI hands a HELLO to the
    /// server of the version it asks for. It starts and stops with the station
    /// port.
    /// </para>
    /// <para>
    /// <b>An EMSP that connects is written down as a connection</b> of the type
    /// "EMSP", one the other end makes, of its version of OCPI - and nothing
    /// else gets in over OCPI. It signs in at the door of the station port,
    /// over the same logins and the same accepted chains, and over SSH as a
    /// station does - but for the subsystem of OCPI alone.
    /// </para>
    /// <para>
    /// <b>The one or the other.</b> A charging station does not come in over
    /// OCPI - a login that is no EMSP written down is turned away there -, and
    /// an EMSP does not come in as a charging station over OCPP: the name of a
    /// connection of OCPI is that connection's (see OCPPServingNode.LetInAsStation),
    /// and over SSH it opens the subsystem of OCPI and no other.
    /// </para>
    /// <para>
    /// The message server of OCPI also says how this CSMS connects to an EMSP
    /// itself: the subprotocols of the version a connection says.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// What the door of OCPI at the station port calls the port and who
        /// comes to it.
        /// </summary>
        public static readonly WebSocketSignInWords EMSPWords = new () {
                                                                    Port            = "the station port",
                                                                    Who             = "An EMSP",
                                                                    PinnedLogin     = "the EMSP",
                                                                    Realm           = "OCPI",
                                                                    Tags            = [ "ocpi", "emsp" ],
                                                                    InboundTags     = [ "ocpi", "emsp" ]
                                                                };

        #endregion

        #region Properties

        /// <summary>
        /// The message server of OCPI on the station port: one WebSocket server
        /// and one server over SSH per version.
        /// </summary>
        public MessageServer?  OCPIServer    { get; private set; }

        #endregion


        #region EMSPOf(Line)

        /// <summary>
        /// The party at the far end of a line of OCPI: that of the connection
        /// of the EMSP it is - one that comes in, by the name the EMSP came
        /// under, one this CSMS makes, by the name it gave the far end -, of
        /// the version the line speaks; or null, and what it asks is refused.
        /// </summary>
        /// <param name="Line">A line of OCPI.</param>
        public OCPIParty? EMSPOf(OCPIMessageLine Line)

            => Connections?.Connections.FirstOrDefault(connection => connection.OCPIVersion is not null &&
                                                                     connection.OCPIVersion == Line.Version &&
                                                                     (connection.Inbound
                                                                          ? connection.InboundName == Line.FarEnd.ToString() || NextHopOf(connection) == Line.FarEnd
                                                                          : NextHopOf(connection) == Line.FarEnd)) is { } connection

                   ? OCPIPartnerLines.PartyOf(connection)
                   : null;

        #endregion

        #region OCPILineTo(Party, Version)

        /// <summary>
        /// The line of OCPI of the given version to a roaming partner - an EMSP
        /// that connects to this CSMS under a login that names its party,
        /// "DE-GDF", or one this CSMS connects to, over a WebSocket or SSH -,
        /// and the name it is reached by; or null where the partner is not
        /// connected so, and is spoken to over HTTP.
        /// </summary>
        /// <param name="Party">The OCPI party of the partner.</param>
        /// <param name="Version">The version of OCPI: "2.2.1".</param>
        public (NetworkingNode_Id Destination, OCPIMessageLine Line)? OCPILineTo(Party_Idv3  Party,
                                                                                String      Version)

            => ocpiNetworkingNode is not null && Connections is not null && OCPITransports.MayUseLines(Party)
                   ? OCPIPartnerLines.LineTo(ocpiNetworkingNode.Messaging, Connections.Connections, Party, Version)
                   : null;

        #endregion

        #region OCPIPartnersOnLines(Version)

        /// <summary>
        /// The OCPI parties of the EMSPs that are written down as connections of
        /// the given version of OCPI - that connect to this CSMS, or that this
        /// CSMS connects to -, whether their line is up at the moment or not.
        /// </summary>
        /// <remarks>
        /// What is pushed to the roaming partners goes to these as well: an
        /// EMSP that speaks to this CSMS over its line alone need not be a
        /// roaming partner of the OCPI library, with a token and a versions
        /// URL, to be told.
        /// </remarks>
        /// <param name="Version">The version of OCPI: "2.3.0".</param>
        public IEnumerable<Party_Idv3> OCPIPartnersOnLines(String Version)

            => Connections is null
                   ? []
                   : Connections.Connections.
                                 Where   (connection => connection.ConnectionType == ConnectionType.EMSP &&
                                                        connection.OCPIVersion    == Version).
                                 Select  (OCPIPartnerLines.PartyOf).
                                 Where   (party      => party is not null).
                                 Select  (party      => party!.Id).
                                 Where   (OCPITransports.MayUseLines).
                                 Distinct().
                                 ToArray ();

        #endregion

        #region (private) HostTheEMSPsThatConnect()

        /// <summary>
        /// The message server of OCPI, hosted on the station port. Nothing is
        /// let in until the station port runs.
        /// </summary>
        /// <remarks>
        /// After the station port, which hands it its WebSockets, and after the
        /// networking node of OCPI, which its servers are attached to.
        /// </remarks>
        private void HostTheEMSPsThatConnect()
        {

            if (StationPort is not { } stationPort)
                return;

            OCPIServer = HostMessageServer(
                             stationPort,
                             OCPIMessageServer.Protocol(
                                 NetworkingNode:  () => OCPINetworkingNode,
                                 Versions:        OCPIVersions.Select(version => version.Label)
                             ),
                             new MessageServerSetup(
                                 Configuration:   null,
                                 DefaultTCPPort:  DefaultStationServerPort,
                                 Listener:        StationListener,
                                 LoginNoun:       "EMSP",
                                 Words:           EMSPWords,
                                 LogTags:         [ "ocpi", "emsp" ]
                             )
                         );

        }

        #endregion

    }

}
