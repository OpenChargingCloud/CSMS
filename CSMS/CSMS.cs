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

using System.Net.Sockets;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

using cloud.charging.open.protocols.OCPP.Node;
using cloud.charging.open.protocols.OCPP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Logins;

using OCPPv2_1_CSMS = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPv1_6_CS   = cloud.charging.open.protocols.OCPPv1_6;

using cloud.charging.open.CSMS.Configuration;
using cloud.charging.open.CSMS.CommandLine;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// One CSMS: the OCPP node it speaks through, the HTTP server
    /// in front of it, the JSON API at "/api" and the web interface at "/".
    /// </summary>
    /// <remarks>
    /// The web interface is a bundle of HTML, CSS and JavaScript built by
    /// webpack from Frontend/ and embedded into this assembly, so that the
    /// CSMS is one file to deploy and needs nothing installed beside it.
    /// The browser and the CSMS talk over the JSON API and one
    /// Server-Sent Events stream; nothing is rendered on the server.
    ///
    /// A CSMS sits above the charging stations and the local controllers
    /// that connect to it, and is the thing they are all pointed at. That is
    /// what this web interface is for: it is the one place where somebody can
    /// see which of them got in, which were turned away and why, without
    /// reading a log file over somebody else's shoulder.
    ///
    /// What every one of these programs is before it is anything in
    /// particular - the log, the configuration file, name resolution and the
    /// time, the certificate store, the accounts, and the HTTP server with the
    /// web interface behind it - is the <see cref="WWCPNode"/> below. A CSMS
    /// is one of those with sections of its own in the same file, its own
    /// JSON API below "/api", a server on a port of its own for the charging
    /// stations, the OCPI endpoints its roaming partners call, and the OCPP
    /// node it speaks through.
    /// </remarks>
    public partial class CSMS : OCPPServingNode
    {

        #region Data

        /// <summary>
        /// The manifest resource prefix of the embedded frontend bundle
        /// (see the EmbedFrontend target of CSMS.csproj).
        /// </summary>
        public const String  HTTPRoot            = "cloud.charging.open.CSMS.HTTPRoot.";

        /// <summary>
        /// The TCP port the web interface listens on, unless another is given.
        /// </summary>
        /// <remarks>
        /// Next to the ports the other OpenChargingCloud boxes use - a charging
        /// station 2348 and 2349, a local controller 2350 - and not one of them:
        /// a CSMS, a controller and a station are routinely tried out on the
        /// same bench, and two web interfaces fighting over one socket is a
        /// confusing way to find that out. The node below has a port of its own
        /// for a node of no particular kind, and this one is handed to it rather
        /// than left to it.
        /// </remarks>
        public static new readonly IPPort DefaultHTTPPort = IPPort.Parse(2351);

        /// <summary>
        /// The port the charging stations connect to, where the configuration
        /// file names none: the one after the web interface's.
        /// </summary>
        public static readonly IPPort DefaultStationServerPort = IPPort.Parse(2352);

        /// <summary>
        /// What a CSMS is to the node below it: what it calls itself in
        /// everything it says, the tag of its own entries, its product, the one
        /// organization of its accounts and what its log files are called.
        /// Known before one is made, for what -h shows.
        /// </summary>
        /// <remarks>
        /// Every name as it was before there was a node below: the entries
        /// about the CSMS itself are tagged "csms", the Server header says
        /// "OpenChargingCloud CSMS", and a day's log file is
        /// "csms-2026-09-25.log" - so that a log directory kept since then
        /// goes on under the same names, and nothing reading one has to learn
        /// a second. The organization is written into the accounts at the
        /// first start and read back at every start after it, and must never
        /// change at all.
        /// </remarks>
        public static readonly NodeKind  CSMSKind  = new (
                                                         Name:           "CSMS",
                                                         Tag:            "csms",
                                                         Product:        "CSMS",
                                                         Organization:   DefaultOrganization,
                                                         LogFilePrefix:  "csms"
                                                     );

        /// <summary>
        /// The kinds of certificate this CSMS keeps in the store of the node
        /// below.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Three of the four kinds of TLS: the roots a server it connects to
        /// may chain to - a time server's, a name server's over TLS - the
        /// server certificates it recognises by their fingerprints, and what it
        /// presents itself.
        /// </para>
        /// <para>
        /// And the three roots of the PKI of ISO 15118 a CSMS stands in: the
        /// V2G root its charging stations' certificates chain to, the Mobility
        /// Operator roots of the contracts charged under, and the OEM roots of
        /// the vehicles that ask for one. None of a vehicle's own credentials: a
        /// CSMS is no vehicle, and has no contract of its own to present.
        /// </para>
        /// <para>
        /// Not the charging station server's own keys, nor the chains it
        /// accepts charging stations by, which are stores of their own beside
        /// the configuration file: ocpp-server-keys and ocpp-client-trust.
        /// </para>
        /// <para>
        /// And so not the fourth kind of TLS, the client root. The clients
        /// that connect to a CSMS are its charging stations, and they are let
        /// in by those chains - a client root kept here was one nothing read,
        /// shown on the Certificate store page as believed while it let no
        /// station in. One kept before stays in the store's index as it was,
        /// switch and label with it.
        /// </para>
        /// </remarks>
        public static readonly IReadOnlyList<CertificateKind>  CertificateKinds = [
            CertificateKind.V2GRoot,
            CertificateKind.MORoot,
            CertificateKind.OEMRoot,
            CertificateKind.TLSRoot,
            CertificateKind.TLSServer,
            CertificateKind.TLSIdentity
        ];

        /// <summary>
        /// What a line the libraries below write has to contain to be tagged,
        /// and with what: the table the debug bridge of a CSMS reads by.
        /// </summary>
        /// <remarks>
        /// What a CSMS overhears is mostly OCPP going past it in both
        /// directions, so the table leans that way: which side a line is
        /// about - this CSMS or one of the charging stations connected to it -
        /// is worth more here than which layer it came from. None of the
        /// vehicle's ISO 15118 and SLAC, which a CSMS never hears.
        /// </remarks>
        public static readonly IReadOnlyList<(String Needle, String Tag)> TraceTags = [
            ("ocpp",               "ocpp"),
            ("bootnotification",   "ocpp"),
            ("heartbeat",          "ocpp"),
            ("websocket",          "websocket"),
            ("http",               "http"),
            ("tls",                "tls"),
            ("certificate",        "tls"),
            ("dns",                "dns"),
            ("nts",                "nts"),
            ("ntp",                "nts"),
            ("csms",               "csms"),
            ("charging station",   "station"),
            ("chargingstation",    "station"),
            ("chargebox",          "station"),
            ("routing",            "routing"),
            ("forward",            "routing")
        ];

        /// <summary>
        /// The organization the accounts of this CSMS are in.
        /// </summary>
        /// <remarks>
        /// A CSMS on a bench has no organizations to speak of, and this one
        /// exists because the HTTPExt API's sign-in refuses an account that is
        /// in none - "You do not have access to any organization!" - however
        /// right its password is. So there is exactly one, named after the
        /// thing it stands for.
        /// </remarks>
        public const String  DefaultOrganization           = "CSMS";

        private readonly  OCPPv2_1_CSMS.TestCSMSNode            csms01;
        private readonly  OCPPv1_6_CS.TestCentralSystemNode     csms16;

        #endregion

        #region Properties

        /// <summary>
        /// Who this CSMS says it is when it speaks OCPP.
        /// </summary>
        /// <remarks>
        /// As it was read at the start. Unlike the name servers and the time
        /// server this is not changeable while running - see
        /// <see cref="OCPPConfiguration"/> for why an identification is a
        /// different kind of setting from an address.
        /// </remarks>
        public OCPPConfiguration      OCPP                   { get; }

        /// <summary>
        /// The OCPP 2.1 CSMS node this CSMS speaks through.
        /// </summary>
        public OCPPv2_1_CSMS.TestCSMSNode  Node
            => csms01;

        /// <summary>
        /// The OCPP 1.6 central system node this CSMS speaks through to the
        /// charging stations of OCPP 1.6, under the same name as the one of
        /// OCPP 2.1.
        /// </summary>
        public OCPPv1_6_CS.TestCentralSystemNode  Node1_6
            => csms16;

        /// <summary>
        /// The JSON API at "/api/".
        /// </summary>
        public CSMSHTTPAPI            API                    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a CSMS with a web interface in front of it.
        /// Nothing listens yet: <see cref="WWCPNode.Start"/> does.
        /// </summary>
        /// <param name="DNSClient">The DNS client used by everything below.</param>
        /// <param name="NTSClient">The time client.</param>
        /// <param name="HTTPServer">An HTTP server to register within, or null to make one.</param>
        /// <param name="BasePath">What everything of this CSMS sits below; the root by default. Something else only where several of these programs share one HTTP server.</param>
        /// <param name="HTTPRootPath">The root path of the JSON API, "/api" below <paramref name="BasePath"/> by default.</param>
        /// <param name="ExtAPI">An HTTPExt API to sign in against, or null for one of this CSMS's own. Handing one in is what makes one sign-in open several of these programs at once.</param>
        /// <param name="AccountsPath">The directory the accounts live in between starts.</param>
        /// <param name="HTTPHostname">The address to listen on; the loopback address by default.</param>
        /// <param name="HTTPPort">The TCP port to listen on; <see cref="DefaultHTTPPort"/> by default.</param>
        /// <param name="ConfigFile">Where everything this CSMS can be told in writing lives: one file, whose sections the node below and the CSMS each read for themselves; "configuration.json" beside the process by default.</param>
        /// <param name="OCPP">Who this CSMS says it is in OCPP, unless the configuration file says otherwise.</param>
        /// <param name="OCPI">Who this CSMS is in OCPI, unless the configuration file says otherwise.</param>
        /// <param name="Frontend">Where the web interface comes from; the bundle embedded in this assembly by default.</param>
        /// <param name="CertificatesPath">The directory the certificate store of the node below lives in between starts; what the file says, or "certificates" beside it, by default.</param>
        /// <param name="Log">The event log; a new one by default.</param>
        /// <param name="LogToConsole">Whether the event log is also written to the console.</param>
        /// <param name="ConsoleLogLevel">What the console shows of it.</param>
        /// <param name="LogPath">The directory the log files are written to, or null to write none.</param>
        /// <param name="BridgeDebugLog">Whether what the libraries below write with DebugX ends up in the log.</param>
        /// <param name="TimeProvider">Where this CSMS reads the time; the system clock by default.</param>
        /// <param name="SSH">What the program says about serving the command line over SSH; nothing by default - see SSHSettings.</param>
        /// <param name="Web">What the program says about HTTPS of its own and the reverse proxies in front, over the "web" section of the configuration file; nothing by default, and then only the file says it - see WebConfiguration.</param>
        public CSMS(DNSClient?             DNSClient          = null,
                    NTSClient?             NTSClient          = null,
                    HTTPServer?            HTTPServer         = null,
                    HTTPPath?              BasePath           = null,
                    HTTPPath?              HTTPRootPath       = null,
                    HTTPExtAPI?            ExtAPI             = null,
                    String?                AccountsPath       = null,
                    IPAddress?            HTTPHostname       = null,
                    IPPort?                HTTPPort           = null,
                    WWCPConfigFile?        ConfigFile         = null,
                    OCPPConfiguration?     OCPP               = null,
                    OCPIConfiguration?     OCPI               = null,
                    IStaticContentSource?  Frontend           = null,
                    String?                CertificatesPath   = null,
                    EventLog?              Log                = null,
                    Boolean                LogToConsole       = true,
                    LogLevel               ConsoleLogLevel    = LogLevel.Info,
                    String?                LogPath            = null,
                    Boolean                BridgeDebugLog     = true,
                    TimeProvider?          TimeProvider       = null,
                    SSHSettings?           SSH                = null,
                    WebConfiguration?      Web                = null)

            : base(Kind:               CSMSKind,
                   Version:            typeof(CSMS).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
                   HTTPPort:           HTTPPort ?? DefaultHTTPPort,
                   HTTPHostname:       HTTPHostname,
                   HTTPServer:         HTTPServer,
                   BasePath:           BasePath,
                   HTTPRootPath:       HTTPRootPath,
                   ExtAPI:             ExtAPI,
                   AccountsPath:       AccountsPath,
                   Resources:          CSMSAccess.Resources,
                   RoleDefinitions:    CSMSAccess.Roles,
                   ConfigFile:         ConfigFile,
                   DNSClient:          DNSClient,
                   NTSClient:          NTSClient,
                   Frontend:           Frontend ?? new EmbeddedContentSource(HTTPRoot, typeof(CSMS).Assembly),

                   CertificatesPath:   CertificatesPath,
                   CertificateKinds:   CertificateKinds,
                   CertificateUsages:  [ StationsCertificateUsage ],

                   Log:                Log,
                   LogToConsole:       LogToConsole,
                   ConsoleLogLevel:    ConsoleLogLevel,
                   LogPath:            LogPath,
                   BridgeDebugLog:     BridgeDebugLog,
                   TraceTags:          TraceTags,
                   TimeProvider:       TimeProvider,
                   SSH:                SSH,
                   Web:                Web)

        {

            // "this." throughout, and not for tidiness: the parameters of this
            // constructor shadow the properties of the same name, and a
            // parameter such as "Log" or "ConfigFile" is null whenever the
            // caller did not bring one of its own.

            #region What the configuration file says about a CSMS

            // Its own sections of the document the node below has already
            // read: the ones that reading passed over are the ones this is
            // for. A file that is there but cannot be read has stopped the
            // node before this line; a section of it that is wrong stops the
            // CSMS here, for the same reason - somebody wrote down what their
            // CSMS is and got it wrong, and quietly running as something else
            // instead would be worse than stopping.
            if (!CSMSConfiguration.TryParse(ConfigurationDocument, out var configuration, out var problem))
                throw new InvalidOperationException($"'{this.ConfigFile.Path}': {problem} Repair or remove '{this.ConfigFile.Path}' and start again.");

            if (!configuration.IsEmpty)
                this.Log.Info($"CSMS configuration from '{this.ConfigFile.Path}': {configuration}.", "config");

            #endregion

            #region Who this CSMS says it is

            this.OCPP = configuration.OCPP
                            ?? OCPP
                            ?? new OCPPConfiguration();

            #endregion

            #region The JSON API

            this.Log.Info(
                OwnsExtAPI
                    ? $"The HTTPExt API is at '{this.ExtAPI.RootPath}', its accounts in '{this.ExtAPI.DatabaseFileName}'."
                    : $"This CSMS signs in against accounts it shares, at '{this.ExtAPI.RootPath}'.",
                "web", "http"
            );

            // The JSON API at "/api", beside the web interface the node below
            // has already put at "/". The more specific of the two, so that an
            // unknown /api path never reaches the single-page-application
            // stub.
            this.API           = new CSMSHTTPAPI(
                                     HTTPServer:  this.HTTPServer,
                                     CSMS:        this,
                                     ExtAPI:      this.ExtAPI,
                                     Log:         this.Log,
                                     APIPath:     this.HTTPRootPath,
                                     Version:     Version
                                 );

            #endregion

            #region The OCPP node

            csms01 = BuildOCPPNode(this.OCPP);

            // The charging stations of OCPP 1.6 are served by a node of their
            // own, under the same name: the station port hands it every
            // WebSocket that asks for OCPP 1.6 (CSMS.Connecting.cs, Node16).
            csms16 = BuildOCPP16Node(this.OCPP);

            // Before anything that takes a request in a station's name: in the
            // overlay network a frame names its sender itself, and a station's
            // connection speaks for itself alone (see CSMS.SenderGate.cs).
            AttachSenderGate(csms01);
            AttachSenderGate(csms16);

            AttachSSHKeyEnrolment(csms01);

            // ResolveDNS from the stations and local controllers, over the
            // station port - over OCPP 2.1 as itself, over OCPP 2.0.1 and 1.6 as
            // a DataTransfer: answered by "dns.ocppResolver", which is off
            // unless switched on, from its zone or asked of this CSMS's own
            // name servers (white paper "DNS over OCPP", sections 3.1 and 5).
            OCPPConnecting.ServeResolveDNS(csms01, csms16);

            // The key pins of the stations behind the local controllers: the
            // signing key of the pin sets, the store, and the stations'
            // security events of key pins (see CSMS.KeyPins.cs).
            BuildKeyPins();

            this.Log.Info($"OCPP 2.1 CSMS '{csms01.Id}' is set up as {csms01.VendorName} {csms01.Model}.", "ocpp");
            this.Log.Info($"OCPP 1.6 central system '{csms16.Id}' is set up beside it, for the charging stations of OCPP 1.6.", "ocpp");

            // The CSRs of the charging stations, to the PKI the file names -
            // and not to the test CA of the node.
            BuildCertificateSigning(configuration.CertificateSigning);

            // The cards of the charging stations, by the tokens the roaming
            // partners sent - and not by the list of the node, which nothing
            // fills, and the three tokens it accepts for testing.
            BuildAuthorization();

            // How the EVSEs of the stations stand, to the EVSEs of the
            // locations they stand at, and from there to the roaming partners
            // (see CSMS.EVSEs.cs).
            BuildEVSEStatus();

            #endregion

            #region The server the charging stations connect to

            // After the node, because it is attached to it, and after the
            // configuration file, because what it listens on is written there.
            // Nothing listens yet: OnListening does, once the node below has
            // its own port.
            // Its server keys of before, kept in a directory of their own, are
            // server identities of the certificate store now: moved there
            // before the server chooses what it presents.
            MoveServerKeysIntoTheStore(Path.Combine(Path.GetDirectoryName(this.ConfigFile.Path) ?? ".", FormerServerKeysDirectoryName));

            // The CSMS's port where the file names none - not written to the
            // file, which goes on saying "the default decides".
            BuildOCPPServer((configuration.OCPPServer ?? new WebSocketServerConfiguration()) with {
                                TCPPort = configuration.OCPPServer?.TCPPort ?? DefaultStationServerPort
                            });

            #endregion

            #region The charging stations and local controllers this CSMS connects to

            // After the logins of the charging stations, because a node that
            // is connected to is one of them. Nothing is connected to yet: OnStarted
            // does, once everything else is up.
            BuildConnectionStores();

            #endregion


            #region The OCPI endpoints the roaming partners call

            // After the HTTPExt API, because they hang off it, and after the
            // configuration file, because who this operator is in OCPI is
            // written there. They share the HTTP server above rather than
            // opening a port of their own: OCPI is plain HTTP, and one
            // operator is one address to point a partner at - and not the
            // port the charging stations connect to, which is the other
            // protocol entirely.
            BuildOCPI(configuration.OCPI ?? OCPI);

            #endregion

            #region The EMSPs that connect to this CSMS over OCPI

            // After the station server, which hands them their WebSockets,
            // after the networking node of OCPI of the connection stores, which
            // they are attached to, and after OCPI, because the versions they
            // speak are the ones this CSMS speaks. See CSMS.EMSPsThatConnect.cs.
            HostTheEMSPsThatConnect();

            #endregion

            #region The charging tickets the stations started on

            // After OCPI, because a transaction that ended is a charge detail
            // record of OCPI 2.3.0 - see CSMS.ChargingTickets.cs.
            BuildChargingTickets();

            #endregion

            #region The transactions started with the cards of the partners

            // After OCPI and the tickets: each is a session and a charge detail
            // record of OCPI 2.3.0 - see CSMS.CardCharges.cs.
            BuildCardCharges();

            #endregion

            #region What somebody signed in over SSH gets

            // A CSMS's command line, with its commands beside the node's -
            // whichever program runs this CSMS, not only the program CSMSCLI.
            // Before the node starts, as the node asks; a program with a
            // command line of its own sets another after this.
            CommandLines = (terminal, caller) => new CSMSCLI(this, terminal, caller);

            #endregion

            #region The page somebody without a card or a contract pays at

            // On a server and a port of its own, where the file switches it
            // on - see CSMS.WebPayments.cs. Last, because a server ticks from
            // when it is built, and nothing after this can throw and leave it
            // to nobody.
            BuildWebPayments(configuration.WebPayments);

            #endregion

        }

        #endregion


        #region (protected override) OnListening()

        /// <summary>
        /// The charging stations' port, once the web interface has its own.
        /// </summary>
        /// <remarks>
        /// Before this CSMS calls itself started, so that a charging station
        /// server that cannot have its port ends the start rather than leaving
        /// a CSMS that says it is listening and that no station can reach. The
        /// socket layer throws the same exception for both servers, and its own
        /// words for it name neither the port nor what the port was for; both
        /// are known here. The node below lets go of the web interface's port
        /// again on the way out.
        /// </remarks>
        protected override async Task OnListening()
        {

            // With the EMSPs that connect over OCPI, at the station port and over
            // SSH - see CSMS.EMSPsThatConnect.cs.
            await StartOCPPServer();

            // A tool speaking OCPP to this CSMS over its SSH server, where the
            // file says so - see OCPPServingNode.Commissioning.cs.
            StartCommissioning();

            // The payment page, after the stations' port: a page that sells
            // charges at stations that cannot connect yet is no use to anybody.
            await StartWebPayments();

            // The charge detail records of the charging tickets the EMSPs did
            // not take yet, sent again - see CSMS.ChargingTickets.cs.
            StartChargingTickets();

            // And those of the partners' cards - see CSMS.CardCharges.cs.
            StartCardCharges();

        }

        #endregion

        #region (protected override) OpensSSHTunnels

        /// <summary>
        /// A CSMS opens SSH tunnels to the stations it serves: ssh -J through it, for
        /// an account that may run "ssh-tunnels" - see OCPPServingNode.SSHTunnels.cs.
        /// </summary>
        protected override Boolean OpensSSHTunnels
            => true;

        #endregion

        #region (protected override) OnStarted()

        /// <summary>
        /// What a CSMS says once it is up: where its API is, and where its
        /// roaming partners find it.
        /// </summary>
        protected override Task OnStarted()
        {

            Log.Info   ($"The JSON API is at {APIURL}v1/status", "web", "http");
            Log.Notice ($"Roaming partners find this operator at {OCPIVersionsURL} " +
                        $"(OCPI {String.Join(", ", OCPIVersions.Select(version => version.Label))}, " +
                        $"{RemotePartyCount} partner(s), {LocationCount} location(s)).",
                        "ocpi");

            // The charging stations and local controllers that cannot connect to
            // this CSMS: connected to once it is up, and not waited for.
            return ConnectToTheNodesBelow();

        }

        #endregion

        #region (protected override) OnStopping()

        /// <summary>
        /// End what this CSMS holds open beyond the web interface, before the
        /// server stops.
        /// </summary>
        /// <remarks>
        /// The charging station server. The event streams of the JSON API are
        /// not among what this ends - the node ends them itself before it asks
        /// this, as it does for every kind of node.
        /// </remarks>
        protected override async Task OnStopping()
        {

            // The charging station server stops even where what comes before
            // it throws: a stop that failed has stopped all the same, the node
            // below does not stop a second time, and nothing else would close
            // the charging station port.
            try
            {
                WhileStopping?.Invoke();
            }
            finally
            {
                try
                {
                    // First, so that nobody is shown a price for a station
                    // this CSMS is about to hang up on.
                    try
                    {
                        await StopWebPayments();
                    }
                    finally
                    {
                        try
                        {
                            await StopChargingTickets();
                        }
                        finally
                        {
                            await StopCardCharges();
                        }
                    }
                }
                finally
                {
                    await HangUpOnTheNodesBelow();
                    StopCommissioning("the CSMS is stopping");
                    await StopOCPPServer();
                }
            }

        }

        /// <summary>
        /// A test's hook into stopping, before the charging station server
        /// stops: what it throws, Stop() throws, once the charging station
        /// server has stopped all the same.
        /// </summary>
        internal Action? WhileStopping { get; set; }

        #endregion


        #region ConfigurationJSON()

        /// <summary>
        /// What this CSMS is made of, as the Configuration page of the web
        /// interface reads it: what the node below says of itself - the
        /// repositories it was built from among it, one line each with its
        /// commit - and on top the CSMS, its OCPP node, the server the charging
        /// stations connect to and the operator it is in OCPI.
        /// </summary>
        /// <remarks>
        /// Read-only: it answers "what am I running", not "change it". Nothing
        /// here is a secret - the accounts appear as the path they live at and
        /// the route to sign in, and never as anything about a password.
        /// </remarks>
        public override JObject ConfigurationJSON()
        {

            var json = base.ConfigurationJSON();

            // First, because it is the card the page leads with.
            json.AddFirst(new JProperty("CSMS", new JObject(
                              new JProperty("version",        Version),
                              new JProperty("createdAt",      CreatedAt.ToString("o")),
                              new JProperty("machine",        Environment.MachineName),
                              new JProperty("runtime",        Environment.Version.ToString()),
                              new JProperty("os",             Environment.OSVersion.ToString())
                          )));

            json.Add(new JProperty("ocpp",       new JObject(
                         new JProperty("version",          "2.1"),
                         new JProperty("role",             "CSMS"),
                         new JProperty("id",               csms01.Id.ToString()),
                         new JProperty("vendor",           csms01.VendorName),
                         new JProperty("model",            csms01.Model),
                         new JProperty("serialNumber",     csms01.SerialNumber),
                         new JProperty("softwareVersion",  csms01.SoftwareVersion),
                         new JProperty("file",             ConfigFile.Path)
                     )));

            json.Add(new JProperty("stationServer", new JObject(
                         new JProperty("enabled",          OCPPServerEnabled),
                         new JProperty("running",          ocppServerStarted),
                         new JProperty("tls",              ocppServerTLS),
                         new JProperty("url",              OCPPServerURL),
                         new JProperty("sshUrl",           OCPPOverSSHServed ? OCPPServerSSHURL : null),
                         new JProperty("clientAuthentication", new JArray((ocppServerSettings.ClientAuthentication ?? []).Select(authentication => authentication.ToText()))),
                         new JProperty("webSocketLogins",    WebSocketLogins.EnabledCount),
                         new JProperty("trustedChains",    ClientTrust.EnabledCount),
                         new JProperty("hasCertificate",   OCPPServerHasCertificate)
                     )));

            json.Add(new JProperty("ocpi",       new JObject(
                         new JProperty("role",             "CPO"),
                         new JProperty("partyId",          PartyIdText),
                         new JProperty("countryCode",      PartyId.CountryCode.ToString()),
                         new JProperty("party",            PartyId.PartyId.ToString()),
                         new JProperty("name",             BusinessDetails.Name),
                         new JProperty("website",          BusinessDetails.Website?.ToString()),
                         new JProperty("versions",         new JArray(OCPIVersions.Select(version => version.Label))),
                         new JProperty("versionsURL",      OCPIVersionsURL.ToString()),
                         new JProperty("partners",         RemotePartyCount),
                         new JProperty("locations",        LocationCount),
                         new JProperty("tokens",           TokenCount),
                         new JProperty("file",             ConfigFile.Path)
                     )));

            return json;

        }

        #endregion


        #region (private) BuildOCPPNode(Configuration)

        /// <summary>
        /// The OCPP 2.1 node this CSMS speaks through.
        /// </summary>
        /// <remarks>
        /// Every HTTP API the node brings of its own is switched off, and that
        /// is the one place where this differs from letting an
        /// <c>ACSMSNode</c> look after itself: left alone it would build a
        /// second HTTP server and a second HTTPExt API, on a port it picked,
        /// beside the ones the node below already made. One CSMS is one address
        /// to point a browser at - so the server and the HTTPExt API are the
        /// node's, made where the listening address, the port and the moment of
        /// starting are decided, and the OCPP node is handed a role rather than
        /// a socket.
        ///
        /// Nothing listens here either. Building the node and opening the port
        /// the charging stations come through are two different things, and the
        /// second one is not something a constructor should do on the way past.
        /// </remarks>
        private OCPPv2_1_CSMS.TestCSMSNode BuildOCPPNode(OCPPConfiguration Configuration)

            => new (

                   Id:                             NetworkingNode_Id.Parse(Configuration.NodeId     ?? OCPPConfiguration.DefaultNodeId),
                   VendorName:                     Configuration.VendorName                         ?? OCPPConfiguration.DefaultVendorName,
                   Model:                          Configuration.Model                              ?? OCPPConfiguration.DefaultModel,
                   SerialNumber:                   Configuration.SerialNumber,
                   SoftwareVersion:                Configuration.SoftwareVersion                    ?? Version,
                   Description:                    I18NString.Empty,

                   HTTPAPI_Disabled:               true,
                   HTTPAPI_EventLoggingDisabled:   true,
                   HTTPDownloadAPI_Disabled:       true,
                   HTTPUploadAPI_Disabled:         true,
                   WebAPI_Disabled:                true,
                   NTSServer_Disabled:             true,

                   ControlWebSocketServer:         null,

                   DisableSendHeartbeats:          true,
                   DisableMaintenanceTasks:        true,

                   DNSClient:                      this.DNSClient

               );

        #endregion

        #region (private) BuildOCPP16Node(Configuration)

        /// <summary>
        /// The OCPP 1.6 node this CSMS speaks through to the charging stations
        /// of OCPP 1.6: under the same name, vendor and model as the one of
        /// OCPP 2.1, and with every HTTP API of its own switched off for the
        /// same reason (see <see cref="BuildOCPPNode"/>).
        /// </summary>
        private OCPPv1_6_CS.TestCentralSystemNode BuildOCPP16Node(OCPPConfiguration Configuration)

            => new (

                   Id:                        NetworkingNode_Id.Parse(Configuration.NodeId     ?? OCPPConfiguration.DefaultNodeId),
                   VendorName:                Configuration.VendorName                         ?? OCPPConfiguration.DefaultVendorName,
                   Model:                     Configuration.Model                              ?? OCPPConfiguration.DefaultModel,
                   SerialNumber:              Configuration.SerialNumber,
                   SoftwareVersion:           Configuration.SoftwareVersion                    ?? Version,
                   Description:               I18NString.Empty,

                   HTTPAPI_Disabled:          true,
                   HTTPUploadAPI_Disabled:    true,

                   ControlWebSocketServer:    null,

                   DisableSendHeartbeats:     true,
                   DisableMaintenanceTasks:   true,

                   DNSClient:                 this.DNSClient

               );

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Stop listening, write out what the OCPI library still holds for its
        /// files, let go of the stores of the charging station server, and then
        /// of what the node below holds.
        /// </summary>
        public override async ValueTask DisposeAsync()
        {

            // Stopped first, so that no charging station is still being let in
            // against a store that has already been let go of, and no roaming
            // partner changes anything once the OCPI library's queue is written
            // out. That is written out even where stopping throws: a
            // registration a partner accepted may be among it, and nothing else
            // writes it down. A stop that threw has stopped all the same, and
            // the node below does not stop again; it lets go of what it holds
            // even where this throws.
            try
            {

                try
                {
                    await Stop();
                }
                finally
                {
                    try
                    {
                        await DisposeOCPI();
                    }
                    finally
                    {
                        await LetGoOfWebPayments();
                    }
                }

            }
            finally
            {
                await base.DisposeAsync();
            }

        }

        #endregion

        #region (private) DisposeOCPI()

        /// <summary>
        /// Write out what the OCPI library still holds for its files, and say
        /// what the file of the partners still refused.
        /// </summary>
        /// <remarks>
        /// A registration a partner accepted while that file refused it was
        /// kept, and the library wrote it down just now where the file took it
        /// at last. Where it still did not, the next start will not know it.
        /// </remarks>
        private async Task DisposeOCPI()
        {

            foreach (var version in OCPIVersions)
                version.StopTelling();

            await ocpiAPI.DisposeAsync();

            // Its timers, and whatever it is still connected to.
            if (ocpiNetworkingNode is not null)
                await ocpiNetworkingNode.Stop(Message: "The CSMS is shutting down.");

            foreach (var version in ocpiVersions)
                foreach (var remotePartyId in version.UnsavedRemoteParties)
                    Log.Error(
                        $"OCPI {version.Label}: what this CSMS holds about the roaming partner '{remotePartyId}' could not be written, and the next start will not know it.",
                        "ocpi", "files"
                    );

        }

        #endregion

    }

}
