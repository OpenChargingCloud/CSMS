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

using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Certificates;

using cloud.charging.open.protocols.OCPP.Node;
using cloud.charging.open.protocols.OCPI.Transport;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Logins;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

using OCPPv1_6 = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv2_1 = cloud.charging.open.protocols.OCPPv2_1;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The charging stations, local controllers and gateways this CSMS connects to: the ones
    /// that cannot connect to it - behind a firewall that lets nothing out, on a
    /// network only the back end reaches - and have an OCPP server of their
    /// own for it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// OCPP stays as it is; only who opens the WebSocket is the other way
    /// round. What is connected to is written down as a connection, kept, connected,
    /// followed and connected again by what a charging station and a local
    /// controller connect to their CSMS with (<see cref="WWCPNode"/>, over OCPP: <see cref="OCPPConnecting"/>): the
    /// same store beside the configuration file, the same credentials and
    /// client identities, the same key pins and the same page.
    /// </para>
    /// <para>
    /// What a connection may be is what it may be on every node (see
    /// ConnectionRules): what is said here is what a CSMS does with what it
    /// connects to below it - a charging station, a local controller or a gateway,
    /// each of which it speaks to by its name, routed by that name and not
    /// as "the CSMS". It speaks OCPP 2.1 alone. A connection that names no
    /// node leads to a back end of this CSMS, and is connected to as every node
    /// connects to its back end.
    /// </para>
    /// <para>
    /// <b>And the EMSPs of its roaming agreements, over OCPI.</b> A connection
    /// to an EMSP carries OCPI rather than OCPP, over the networking node of OCPI
    /// of this CSMS (<see cref="OCPINetworkingNode"/>): over a WebSocket of its
    /// subprotocols "ocpi2.2.1" and the like, or over the SSH subsystem
    /// "ocpi@open.charging.cloud". No station is behind an EMSP: the connection
    /// names the party the EMSP is in OCPI, "DE-GDF", and no login of this
    /// CSMS. One that names none is of nobody, and what is asked over it is
    /// refused. An EMSP may connect to this CSMS as well - see
    /// CSMS.EMSPsThatConnect.cs.
    /// </para>
    /// <para>
    /// <b>A node that is connected to is a login of this CSMS all the same.</b>
    /// The name a connection leads to is the name of a login under Logins and
    /// groups: that is where a station is switched off, where a local
    /// controller or a gateway is marked as one - and so may send in the name
    /// of the stations behind it - and where its group says what it may do.
    /// To this CSMS a gateway is what a local controller is: spoken to in the
    /// overlay network, with the stations behind it reached through it. A
    /// connection to a login that is switched off is not connected.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// What the certificate of a charging station or a local controller
        /// this CSMS connects to is judged for, and what a root of the certificate
        /// store is kept for where it vouches for one.
        /// </summary>
        public const String  StationsCertificateUsage  = "stations";

        /// <summary>
        /// How long this CSMS waits before it tries a connection again that
        /// was lost or could not be made, at first and at most.
        /// </summary>
        public static readonly TimeSpan  ReconnectAfterAtFirst  = TimeSpan.FromSeconds(5);
        public static readonly TimeSpan  ReconnectAfterAtMost   = TimeSpan.FromMinutes(5);

        /// <summary>
        /// Whether this CSMS connects: from when it started until it stops.
        /// </summary>
        private Boolean connectsBelow;

        /// <summary>
        /// The networking node of OCPI, which connects to the EMSPs.
        /// </summary>
        private OCPINetworkingNode? ocpiNetworkingNode;

        #endregion

        #region OCPINetworkingNode

        /// <summary>
        /// The networking node of OCPI of this CSMS: what connects to its EMSPs
        /// over a WebSocket or over SSH.
        /// </summary>
        public OCPINetworkingNode OCPINetworkingNode
            => ocpiNetworkingNode ?? throw new InvalidOperationException("The networking node of OCPI of this CSMS is not built yet.");

        #endregion

        #region (static) Constructor

        /// <summary>
        /// What the connections of this process say of the node they are
        /// the connections of: it is a CSMS.
        /// </summary>
        static CSMS()
        {
            NodeWording.Is("CSMS");
        }

        #endregion

        #region Node16 / Node21

        /// <summary>
        /// The node that serves the charging stations of OCPP 1.6 that connect
        /// to this CSMS. A CSMS connects to others in OCPP 2.1 alone (see the
        /// rules of its connections below).
        /// </summary>
        protected override OCPPv1_6.NetworkingNode.AOCPPNetworkingNode? Node16
            => csms16;

        /// <summary>
        /// What the station port offers where the file names nothing: OCPP
        /// 2.1 and 2.0.1, and OCPP 1.6, which this CSMS serves by a node of
        /// its own.
        /// </summary>
        protected override IReadOnlyList<String> DefaultStationSubprotocols
            => [ "ocpp2.1", "ocpp2.0.1", "ocpp1.6" ];

        /// <summary>
        /// The node that speaks OCPP 2.1 for this CSMS.
        /// </summary>
        protected override OCPPv2_1.NetworkingNode.AOCPPNetworkingNode Node21
            => csms01;

        #endregion

        #region ConnectionsCertificateUsage

        /// <summary>
        /// The certificate of a node this CSMS connects to is judged for the use
        /// "stations".
        /// </summary>
        public override String ConnectionsCertificateUsage
            => StationsCertificateUsage;

        #endregion


        #region (private) BuildConnectionStores()

        /// <summary>
        /// The stores of what this CSMS connects to - the connections and their
        /// credentials - beside the configuration file, and how it believes
        /// the servers of its connections by their key pins.
        /// </summary>
        private void BuildConnectionStores()
        {

            var directory = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(ConfigFile.Path)) ?? ".";

            Connections = new ConnectionStore(
                              System.IO.Path.Combine(directory, ConnectionStore.DefaultDirectoryName),
                              TimeProvider,
                              NodeNoun,

                              // OCPP's rules, but in OCPP 2.1: a CSMS has no
                              // node of OCPP 1.6 that connects. And an EMSP
                              // besides, which it connects to over OCPI, and
                              // which is named by its party.
                              OCPPConnecting.Rules with {
                                  Types                = [ .. ConnectionRules.Every, ConnectionType.EMSP ],
                                  Versions             = [ OCPPVersion.OCPP2_1 ],
                                  NamesWhoIsThereOver  = new HashSet<ConnectionUse> { ConnectionUse.OCPI }
                              }

                          );

            keyPinning       = NewKeyPinning();
            OCPPConnecting.MakeTLSClientSource();

            Connections.KnownCertificateIds     = () => Certificates.ByKind(CertificateKind.TLSIdentity).Select(entry => entry.Id);
            Connections.OnNotice               += (level, message) => Log.Log(level, message, "ocpp", "connections");

            // A node that is connected to is a login of this CSMS: where it is
            // switched off, marked as a local controller, and given a group.
            Connections.WhyItLeadsToNoSuchNode  = node => WebSocketLogins?.TryGet(WebSocketLogins.LoginOf(node), out _) == false
                                                              ? $"'{node}' is no login of this CSMS. A charging station or a local controller this CSMS " +
                                                                "connects to is written down under Logins and groups as one that connects is, so that it " +
                                                                "can be switched off, marked as a local controller and given a group."
                                                              : null;

            Connections.OnConnectionsChanged   += () => {
                                                      if (connectsBelow)
                                                          _ = ApplyConnectionChanges();
                                                  };

            // A login switched off, or marked as a local controller: what is
            // connected to it is let go of, or connected as what it is now.
            WebSocketLogins.OnChanged            += () => {
                                                      if (connectsBelow)
                                                          _ = ApplyConnectionChanges();
                                                  };

            // Never used to connect with - a CSMS connects over no ssh:// - and
            // made only when it is: what every node that connects has, for what
            // it shares with them.
            SshKey = new SshClientKey(
                         System.IO.Path.Combine(Connections.Path, SshClientKey.DirectoryName),
                         $"csms@{Environment.MachineName}",
                         NodeNoun:  NodeNoun
                     );

            SshKey.OnNotice += (level, message) => Log.Log(level, message, "ocpp", "connections", "ssh", "security");

            // The EMSPs, over OCPI: a networking node of its own, under the name
            // this CSMS has in OCPP. How a connection of OCPI is made - the
            // subprotocols of the version it says - is set by the message server
            // of OCPI on the station port (CSMS.EMSPsThatConnect.cs).
            ocpiNetworkingNode = new OCPINetworkingNode(
                                     csms01.Id,
                                     I18NString.Create($"The networking node of OCPI of the CSMS '{csms01.Id}'"),
                                     DNSClient,
                                     TimeProvider
                                 );

        }

        #endregion

        #region (private) ConnectToTheNodesBelow() / HangUpOnTheNodesBelow()

        /// <summary>
        /// Make every connection of the store that connects by itself.
        /// </summary>
        /// <remarks>
        /// Nothing here throws: a connection that cannot be made is a line in
        /// the log and a state the page shows, and the charging stations that
        /// connect are let in whether the others are reached or not.
        /// </remarks>
        private async Task ConnectToTheNodesBelow()
        {

            connectsBelow = true;

            var ownConnections = Connections.Connections.Count(connection => connection.AutoConnect);

            if (ownConnections > 0)
                Log.Notice($"This CSMS makes {ownConnections} connection{(ownConnections == 1 ? "" : "s")} by itself: to charging stations and local controllers " +
                            "that cannot connect to it.",
                           "ocpp", "connections");

            try
            {
                await ConnectConfiguredConnections();
            }
            catch (Exception e)
            {
                Log.Warning($"The connections of this CSMS could not be made: {e.Message}", "ocpp", "connections");
            }

        }

        /// <summary>
        /// Hang up on everything this CSMS connected to.
        /// </summary>
        private async Task HangUpOnTheNodesBelow()
        {

            connectsBelow = false;

            try
            {
                await HangUp();
            }
            catch (Exception e)
            {
                Log.Warning($"Hanging up on what this CSMS connected to failed: {e.Message}", "ocpp", "connections");
            }

        }

        #endregion


        #region (protected override) NetworkingModeOf(Connection)

        /// <summary>
        /// A local controller and a gateway are spoken to in the overlay
        /// network, so that the charging stations behind them are reached
        /// through them; a charging station in the plain frame of OCPP.
        /// </summary>
        protected override NetworkingMode? NetworkingModeOf(ConnectionEntry Connection)

            => HasStationsBehind(Connection)
                   ? NetworkingMode.OverlayNetwork
                   : NetworkingMode.Standard;

        #endregion

        #region (protected override) ConnectOverWebSocket(Connection, Basic, Validator, Certificates, TOTP, TOTPLogin, CancellationToken)

        /// <summary>
        /// Open the WebSocket of a connection: to a login of this CSMS that
        /// is switched on, and is what the connection says it is - and with
        /// what brings the connection back when it is lost.
        /// </summary>
        protected override Task<HTTPResponse> ConnectOverWebSocket(ConnectionEntry                                                 Connection,
                                                                   IHTTPAuthentication?                                            Basic,
                                                                   RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  Validator,
                                                                   X509Certificate2[]?                                             Certificates,
                                                                   TOTPConfig?                                                     TOTP,
                                                                   String?                                                         TOTPLogin,
                                                                   CancellationToken                                               CancellationToken)
        {

            if (WhyNotConnected(Connection) is String why)
                throw new InvalidOperationException(why);

            // An EMSP, over OCPI: by the networking node of OCPI, which comes back
            // as the one of OCPP does. Its messages are no OCPP to log.
            if (Connection.Use == ConnectionUse.OCPI)
            {

                OCPINetworkingNode.ReconnectPolicy ??= new WebSocketClientReconnectPolicy(
                                                           InitialDelay:  ReconnectAfterAtFirst,
                                                           MaxDelay:      ReconnectAfterAtMost
                                                       );

                return base.ConnectOverWebSocket(Connection, Basic, Validator, Certificates, TOTP, TOTPLogin, CancellationToken);

            }

            csms01.ReconnectPolicy ??= new WebSocketClientReconnectPolicy(
                                           InitialDelay:  ReconnectAfterAtFirst,
                                           MaxDelay:      ReconnectAfterAtMost
                                       );

            var connecting = base.ConnectOverWebSocket(Connection, Basic, Validator, Certificates, TOTP, TOTPLogin, CancellationToken);

            // The client of this connection is made, and among the clients of the
            // node, before anything of it is awaited: listened to here, it is
            // listened to before its first message.
            LogTheMessagesOf(Connection);

            return connecting;

        }

        #endregion

        #region (private) LogTheMessagesOf(Connection)

        /// <summary>
        /// The clients whose OCPP messages are logged already: a client is
        /// made for every connection, and listened to once.
        /// </summary>
        private readonly System.Runtime.CompilerServices.ConditionalWeakTable<Object, Object>  loggedClients = new ();

        /// <summary>
        /// The OCPP messages over a connection this CSMS made, in the log
        /// as the ones of a charging station that connected are: under the
        /// name the connection leads to, and by the same two switches - see
        /// <see cref="LogOCPPMessage"/>.
        /// </summary>
        /// <param name="Connection">A connection that is being made.</param>
        private void LogTheMessagesOf(ConnectionEntry Connection)
        {

            if (ClientOf(Connection) is not IWWCPWebSocketClient client ||
                !loggedClients.TryAdd(client, client))
            {
                return;
            }

            var node = Connection.RemoteNodeId ?? Connection.URL.ToString();

            client.OnJSONMessageReceived += (timestamp, sender, connection, eventTrackingId, messageTimestamp, sourceNodeId, message, cancellationToken) => {

                LogOCPPMessage("<-", node, message);
                return Task.CompletedTask;

            };

            client.OnJSONMessageSent += (timestamp, sender, connection, eventTrackingId, messageTimestamp, message, sentStatus, cancellationToken) => {

                LogOCPPMessage("->", node, message);
                return Task.CompletedTask;

            };

        }

        #endregion

        #region (protected override) WhatItIsConnectedOn(Connection)

        /// <summary>
        /// A connection is made on what the login of the node it leads to
        /// says: changed, it is let go of and made again - or not connected
        /// any more.
        /// </summary>
        protected override String? WhatItIsConnectedOn(ConnectionEntry Connection)

            => WhyNotConnected(Connection) ?? "";

        #endregion

        #region (protected override) WhyItIsNotConnected(Connection)

        /// <summary>
        /// A connection is not connected where the login of the node it
        /// leads to says against it: nothing of it is tried, and its state
        /// says "not connected" and why.
        /// </summary>
        protected override String? WhyItIsNotConnected(ConnectionEntry Connection)

            => WhyNotConnected(Connection);

        #endregion

        #region WhyNotConnected(Connection)

        /// <summary>
        /// Why the given connection is not connected although it is written
        /// down, or null where it is: what the login of the node it leads to
        /// says against it.
        /// </summary>
        public String? WhyNotConnected(ConnectionEntry Connection)
        {

            // A back end of this CSMS, or an EMSP, and no login of it: connected
            // to as every node connects to its back end.
            if (NodeOf(Connection) is not String node)
                return null;

            if (!WebSocketLogins.TryGet(WebSocketLogins.LoginOf(node), out var login))
                return $"'{node}' is no login of this CSMS any more";

            if (!login.Enabled)
                return $"the login '{node}' is switched off";

            var says  = WhatIsAt(Connection);
            var isA   = login.Kind ?? "charging station";

            if (says != isA)
                return Connection.ConnectionType switch {
                           ConnectionType.LocalController => $"the connection says a local controller is at its other end, and the login '{node}' is {AsMarked(login.Kind)}: " +
                                                             $"mark it, 'localControllers {node} on', or say that a {isA} is there",
                           ConnectionType.Gateway         => $"the connection says a gateway is at its other end, and the login '{node}' is {AsMarked(login.Kind)}: " +
                                                             $"mark it, 'gateways {node} on', or say that a {isA} is there",
                           _                              => $"the connection says a charging station is at its other end, and the login '{node}' is marked as a {isA}: " +
                                                             $"say that a {isA} is there, so that it is spoken to in the overlay network"
                       };

            return null;

        }

        #endregion

        #region WhyItsAnswersMayBeLost(Connection)

        /// <summary>
        /// What is to be known of a connection to a local controller or a gateway whose
        /// URL ends with another name than the one this CSMS has in OCPP, or
        /// null: it is connected to all the same, and warned of.
        /// </summary>
        /// <remarks>
        /// In the overlay network an answer is sent to the node that asked,
        /// by its name. A local controller that was connected to knows this CSMS
        /// by the name it came under; one of today learns the name it asks
        /// with as another name of that line, an older one does not - and
        /// then whatever this CSMS asks the controller or a station behind
        /// it is asked, and its answer goes nowhere: found against a real
        /// local controller. Which of the two is there cannot be seen from
        /// here, so it is said rather than refused.
        /// </remarks>
        /// <param name="Connection">A connection of this CSMS.</param>
        public String? WhyItsAnswersMayBeLost(ConnectionEntry Connection)

            => HasStationsBehind(Connection) &&
               ConnectionEntry.InboundNameOf(Connection.URL) is String comesUnder &&
               comesUnder != csms01.Id.ToString()

                   ? $"Its URL ends with '{comesUnder}', the name this CSMS comes under at the {WhatIsAt(Connection)}, and this CSMS is " +
                     $"'{csms01.Id}' in OCPP. A {WhatIsAt(Connection)} that does not learn the name it is asked with sends its answers, " +
                      "and the ones of the stations behind it, to a node it does not know: what this CSMS asks then runs into its " +
                      "timeout. Where that happens, make the two one - the name at the end of the URL, with the login it signs in " +
                     $"with, or \"ocpp\": {{ \"nodeId\": \"{comesUnder}\" }} in the configuration file - or update the {WhatIsAt(Connection)}."

                   : null;

        #endregion

        #region (protected override) ConnectionIsUp(Connection)

        /// <summary>
        /// A connection this CSMS made is up: said, as a charging station
        /// that connected is - and an EMSP as what it is.
        /// </summary>
        protected override void ConnectionIsUp(ConnectionEntry Connection)
        {

            // An EMSP, over OCPI - one this CSMS connected to; one that connected
            // to it is said as it came in.
            if (Connection.Use == ConnectionUse.OCPI)
            {

                if (!Connection.Inbound && ocppServerSettings.Logging?.Connections != false)
                    Log.Info($"The {WhatIsAt(Connection)} at {Connection.URL} is reached over {Connection.Protocol}, which this CSMS connected to.",
                             "ocpi", "connection");

                return;

            }

            if (ocppServerSettings.Logging?.Connections != false)
                Log.Info($"The {WhatIsAt(Connection)} '{Connection.RemoteNodeId}' is reached at {Connection.URL}, which this CSMS connected to.",
                         "ocpp", "station", "connection");

            // Under another name than its own: connected, and said - on the
            // page, with how the connection stands, and as a warning.
            if (WhyItsAnswersMayBeLost(Connection) is String warning)
            {

                Note(Connection, $"Connected, and will come back by itself if it drops. {warning}");

                Log.Warning($"'{Connection.Description.FirstText()}' ({Connection.URL}): {warning}",
                            "ocpp", "station", "connection");

            }

        }

        #endregion

        #region NodesConnectedTo / IsConnectedTo(Node) / ConnectedAs(Node)

        /// <summary>
        /// The connection this CSMS connects to the given node by, where it connects to
        /// it and the connection is up.
        /// </summary>
        public ConnectionEntry? ConnectedAs(String Node)
        {

            var states = ConnectionStates;

            return Connections.Connections.FirstOrDefault(connection => !connection.Inbound &&
                                                                        NodeOf(connection) == Node &&
                                                                        states.TryGetValue(connection.Id, out var state) &&
                                                                        state.Status == ConnectionStatus.Connected);

        }

        /// <summary>
        /// Whether the given node is one this CSMS connects to, up or not.
        /// </summary>
        public Boolean IsConnectedTo(String Node)

            => Connections.Connections.Any(connection => !connection.Inbound && NodeOf(connection) == Node);

        /// <summary>
        /// The connections this CSMS made that are up, each with the node
        /// at its other end.
        /// </summary>
        public IReadOnlyList<ConnectionEntry> NodesConnectedTo
        {
            get
            {

                var states = ConnectionStates;

                return [.. Connections.Connections.Where(connection => !connection.Inbound &&
                                                                       NodeOf(connection) is not null &&
                                                                       states.TryGetValue(connection.Id, out var state) &&
                                                                       state.Status == ConnectionStatus.Connected)];

            }
        }

        #endregion

        #region (private static) NodeOf(Connection)

        /// <summary>
        /// The node below this CSMS a connection leads to. Over OCPI it names a
        /// party, which is no node of OCPP: whoever is called "DE-GDF" there is
        /// neither a login of this CSMS nor a charging station.
        /// </summary>
        private static String? NodeOf(ConnectionEntry Connection)

            => Connection.Use == ConnectionUse.OCPI
                   ? null
                   : Connection.RemoteNodeId;

        #endregion

        #region (private static) WhatIsAt(Connection) / HasStationsBehind(Connection) / AsMarked(Kind)

        private static String WhatIsAt(ConnectionEntry Connection)

            => Connection.ConnectionType switch {
                   ConnectionType.LocalController => "local controller",
                   ConnectionType.Gateway         => "gateway",
                   ConnectionType.EMSP            => "EMSP",
                   _                              => "charging station"
               };

        /// <summary>
        /// Whether a local controller or a gateway is at the other end of the
        /// given connection: a node with charging stations behind it.
        /// </summary>
        private static Boolean HasStationsBehind(ConnectionEntry Connection)

            => Connection.ConnectionType is ConnectionType.LocalController
                                         or ConnectionType.Gateway;

        private static String AsMarked(String? Kind)

            => Kind is null
                   ? "not marked as one"
                   : $"marked as a {Kind}";

        #endregion

    }

}
