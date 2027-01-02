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

using System.Net;
using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Logins;

using cloud.charging.open.CSMS.ChargingTickets;
using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.WebPayments;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    #region ChargingTickets

    /// <summary>
    /// What the fixtures below send and look for: a ticket, the frames of a
    /// station that started on it, a second station, and an EMSP that takes
    /// charge detail records.
    /// </summary>
    internal static class ChargingTickets
    {

        /// <summary>
        /// The id of a ticket: 32 hexadecimal characters, lower case.
        /// </summary>
        public const String  TicketId  = "3f2a91c04b7d4e18a6c2d0f9b1e87a55";

        /// <summary>
        /// The idTag of OCPP 1.6 the ticket is started with: its first 20
        /// characters.
        /// </summary>
        public const String  ShortId   = "3f2a91c04b7d4e18a6c2";

        /// <summary>
        /// The idTag of OCPP 1.6 that names the ticket in full: its EMSP and
        /// its id - in upper case, as a station may send it.
        /// </summary>
        public const String  IdTag16   = "DE*GDF*3F2A91C04B7D4E18A6C2D0F9B1E87A55";

        /// <summary>
        /// The EMSP that issued it.
        /// </summary>
        public const String  EMSP      = "DE*GDF";

        /// <summary>
        /// A CSMS that speaks OCPI 2.3.0, and calls roaming partners on this
        /// machine.
        /// </summary>
        public static JObject Configuration(JObject Base)
            => TestCSMSs.LoopbackPartners(StationsAtLocations.With230(Base));

        /// <summary>
        /// A TransactionEvent of OCPP 2.1, with the meter in Wh; the idToken of
        /// the ticket - or the given one - in the first.
        /// </summary>
        public static JArray TransactionEvent(String   EventType,
                                              String   TransactionId,
                                              Int32    SequenceNumber,
                                              Decimal  MeterWh,
                                              Int32    EVSEId     = 1,
                                              JObject? IdToken    = null)
        {

            var transactionInfo = new JObject(
                                      new JProperty("transactionId",  TransactionId),
                                      new JProperty("chargingState",  EventType == "Ended" ? "Idle" : "Charging")
                                  );

            if (EventType == "Ended")
                transactionInfo.Add("stoppedReason", "Local");

            var payload = new JObject(
                              new JProperty("eventType",        EventType),
                              new JProperty("timestamp",        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                              new JProperty("triggerReason",    EventType == "Started" ? "Authorized" : EventType == "Ended" ? "StopAuthorized" : "MeterValuePeriodic"),
                              new JProperty("seqNo",            SequenceNumber),
                              new JProperty("transactionInfo",  transactionInfo),
                              new JProperty("evse",             new JObject(new JProperty("id", EVSEId), new JProperty("connectorId", 1))),
                              new JProperty("meterValue",       new JArray(new JObject(
                                  new JProperty("timestamp",     DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                  new JProperty("sampledValue",  new JArray(new JObject(
                                      new JProperty("value",          MeterWh),
                                      new JProperty("measurand",      "Energy.Active.Import.Register"),
                                      new JProperty("unitOfMeasure",  new JObject(new JProperty("unit", "Wh")))
                                  )))
                              )))
                          );

            if (EventType == "Started")
            {
                payload.Add("offline",     true);
                payload.Add("idToken",     IdToken ?? TicketToken());
                payload.Add("customData",  Evidence());
            }

            return new JArray(2, Guid.NewGuid().ToString(), "TransactionEvent", payload);

        }

        /// <summary>
        /// The idToken of the ticket, the EMSP in its additionalInfo.
        /// </summary>
        public static JObject TicketToken(String Id = TicketId)

            => new (
                   new JProperty("idToken",         Id),
                   new JProperty("type",            "ChargingTicket"),
                   new JProperty("additionalInfo",  new JArray(new JObject(
                       new JProperty("additionalIdToken",  EMSP),
                       new JProperty("type",               "EMSP")
                   )))
               );

        /// <summary>
        /// What a station keeps of the start, in the customData: the ticket and
        /// the start request, here stand-ins of them.
        /// </summary>
        public static JObject Evidence()

            => new (
                   new JProperty("vendorId",      "org.openchargingcloud.tickets"),
                   new JProperty("ticket",        "o2F2AmN0eXBuQ2hhcmdpbmdUaWNrZXQ"),
                   new JProperty("startRequest",  "o2F2AmZ0aWNrZXRYIA")
               );

        /// <summary>
        /// A StatusNotification of OCPP 2.1: the EVSE is made at the location.
        /// </summary>
        public static JArray StatusNotification(Int32 EVSEId)

            => new (2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                       new JProperty("timestamp",        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                       new JProperty("connectorStatus",  "Available"),
                       new JProperty("evseId",           EVSEId),
                       new JProperty("connectorId",      1)
                   ));

        /// <summary>
        /// The key id of the EMSP's ticket issuer: a stand-in of the SHA-256 of
        /// its certificate.
        /// </summary>
        public const String  IssuerKeyId  = "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08";

        /// <summary>
        /// A stand-in of the certificate of the EMSP's ticket issuer: the CSMS
        /// passes it on, the station checks it.
        /// </summary>
        public const String  IssuerPEM    = "-----BEGIN CERTIFICATE-----\nTWFkZSB1cCBmb3IgdGhlIHRlc3Rz\n-----END CERTIFICATE-----\n";

        /// <summary>
        /// What an EMSP gives at GET /api/v1/tickets/issuers: one issuer, and a
        /// status lifetime of a day.
        /// </summary>
        public static JObject Issuers(String EMSP = EMSP, params JObject[] More)

            => new (
                   new JProperty("emsp",            EMSP),
                   new JProperty("statusLifetime",  86400),
                   new JProperty("issuers",         new JArray(new[] { Issuer(IssuerKeyId, DateTimeOffset.UtcNow.AddYears(1)) }.Concat(More)))
               );

        /// <summary>
        /// One ticket issuer, as the EMSP gives it.
        /// </summary>
        public static JObject Issuer(String KeyId, DateTimeOffset NotAfter)

            => new (
                   new JProperty("algorithm",  "ML-DSA-44-Ed25519"),
                   new JProperty("kid",        KeyId),
                   new JProperty("signs",      true),
                   new JProperty("subject",    "CN=Ticket issuer"),
                   new JProperty("notAfter",   NotAfter.ToString("o")),
                   new JProperty("pem",        IssuerPEM)
               );

        /// <summary>
        /// A stand-in of a status list: the bytes the EMSP signed, which the
        /// CSMS passes on unchanged.
        /// </summary>
        public static Byte[] StatusList(Byte Version = 1)
            => [ 0xD8, 0x62, 0x84, 0x43, 0xA1, 0x03, 0x18, Version, 0xA0, 0x40, 0x80 ];

        /// <summary>
        /// The EMSP DE*GDF as a roaming partner of OCPI 2.3.0, at the stub.
        /// </summary>
        public static async Task AddTheEMSP(CSMS CSMS, StubEMSP EMSP)
        {

            var result = await StationsAtLocations.Of(CSMS).AddRemoteParty(new RemotePartySpec(
                                   CountryCode.Parse("DE"),
                                   Party_Id.   Parse("GDF"),
                                   Role.EMSP,
                                   "Stub EMSP",
                                   null,
                                   AccessToken.Parse(StubEMSP.TokenOfTheCSMS),
                                   AccessToken.Parse(StubEMSP.Token),
                                   URL.Parse(EMSP.VersionsURL)
                               ));

            Assert.That(result.Success, Is.True, result.Message);

        }

    }

    #endregion

    #region StubEMSP

    /// <summary>
    /// An EMSP of OCPI 2.3.0 with what a charge detail record needs: its
    /// versions, the details of 2.3.0, and the cdrs module it is POSTed to -
    /// which takes it, or refuses it as often as it is told to.
    /// </summary>
    internal sealed class StubEMSP : IAsyncDisposable
    {

        /// <summary>The token the EMSP handed out for the CSMS to call it with.</summary>
        public const String Token = "stub-emsp-token-for-cdrs";

        /// <summary>The token the CSMS handed out for the EMSP to call it with.</summary>
        public const String TokenOfTheCSMS = "csms-token-for-the-stub-emsp";

        private readonly HTTPServer  server;
        private readonly ClosedPort  port;

        public String         VersionsURL  { get; }

        /// <summary>The charge detail records the CSMS POSTed, as they came.</summary>
        public List<JObject>  CDRs         { get; } = [];

        /// <summary>How many of them to refuse before one is taken.</summary>
        public Int32          Refuse       { get; set; }

        /// <summary>The sessions the CSMS PUT, as they came.</summary>
        public List<JObject>  Sessions     { get; } = [];

        /// <summary>The tokens it was asked of in real time, by their uids.</summary>
        public List<String>   Asked        { get; } = [];

        /// <summary>What it answers when it is asked of a token.</summary>
        public String         Allowed      { get; set; } = "ALLOWED";

        /// <summary>The authorization_reference it answers with.</summary>
        public const String   Reference    = "stub-authorization-4711";

        /// <summary>The reports of tickets started on twice the CSMS POSTed, with the Authorization they came with.</summary>
        public List<(String? Authorization, JObject Report)>  DoubleUses  { get; } = [];

        /// <summary>The HTTP status codes to answer the next reports with, before one is taken.</summary>
        public Queue<HTTPStatusCode>  RefuseDoubleUses  { get; } = new();

        /// <summary>What it gives at GET /api/v1/tickets/issuers; null: 404.</summary>
        public JObject?               Issuers           { get; set; } = ChargingTickets.Issuers();

        /// <summary>The status list it gives at GET /api/v1/tickets/status; null: 404.</summary>
        public Byte[]?                Status            { get; set; } = ChargingTickets.StatusList();


        private StubEMSP(HTTPServer Server, ClosedPort Port, String VersionsURL)
        {
            this.server       = Server;
            this.port         = Port;
            this.VersionsURL  = VersionsURL;
        }


        public static async Task<StubEMSP> Start()
        {

            var port    = new ClosedPort();

            port.HandOver();

            var server  = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: port.Number);
            var origin  = $"http://127.0.0.1:{port}";
            var stub    = new StubEMSP(server, port, $"{origin}/versions");
            var api     = server.AddHTTPAPI(HTTPPath.Root);

            api.AddHandler(
                HTTPPath.Parse("/versions"),
                request => Task.FromResult(JSON(request, new JArray(
                               new JObject(
                                   new JProperty("version",  "2.3.0"),
                                   new JProperty("url",      $"{origin}/versions/2.3.0")
                               )
                           ))),
                HTTPMethod.GET
            );

            api.AddHandler(
                HTTPPath.Parse("/versions/2.3.0"),
                request => Task.FromResult(JSON(request, new JObject(
                               new JProperty("version",    "2.3.0"),
                               new JProperty("endpoints",  new JArray(
                                   new JObject(
                                       new JProperty("identifier",  "credentials"),
                                       new JProperty("role",        "RECEIVER"),
                                       new JProperty("url",         $"{origin}/2.3.0/credentials")
                                   ),
                                   new JObject(
                                       new JProperty("identifier",  "cdrs"),
                                       new JProperty("role",        "RECEIVER"),
                                       new JProperty("url",         $"{origin}/2.3.0/cdrs")
                                   ),
                                   new JObject(
                                       new JProperty("identifier",  "sessions"),
                                       new JProperty("role",        "RECEIVER"),
                                       new JProperty("url",         $"{origin}/2.3.0/sessions")
                                   ),
                                   new JObject(
                                       new JProperty("identifier",  "tokens"),
                                       new JProperty("role",        "SENDER"),
                                       new JProperty("url",         $"{origin}/2.3.0/tokens")
                                   )
                               ))
                           ))),
                HTTPMethod.GET
            );

            api.AddHandler(
                HTTPPath.Parse("/2.3.0/cdrs"),
                request => {

                    lock (stub.CDRs)
                    {

                        if (stub.Refuse > 0)
                        {
                            stub.Refuse--;
                            return Task.FromResult(JSON(request, null, 3000, "Not now."));
                        }

                        stub.CDRs.Add(JObject.Parse(request.HTTPBodyAsUTF8String ?? "{}"));

                    }

                    return Task.FromResult(JSON(request, null));

                },
                HTTPMethod.POST
            );

            api.AddHandler(
                HTTPPath.Parse("/2.3.0/sessions/{country}/{party}/{session}"),
                request => {

                    lock (stub.Sessions)
                        stub.Sessions.Add(JObject.Parse(request.HTTPBodyAsUTF8String ?? "{}"));

                    return Task.FromResult(JSON(request, null));

                },
                HTTPMethod.PUT
            );

            // Real-time authorization.
            api.AddHandler(
                HTTPPath.Parse("/2.3.0/tokens/{uid}/authorize"),
                request => {

                    var uid = request.ParsedURLParameters[0];

                    lock (stub.Asked)
                        stub.Asked.Add(uid);

                    return Task.FromResult(JSON(request, new JObject(
                               new JProperty("allowed",                  stub.Allowed),
                               new JProperty("token",                    Card(uid, "NEVER")),
                               new JProperty("authorization_reference",  Reference)
                           )));

                },
                HTTPMethod.POST
            );

            // Beside OCPI, on the EMSP's own API.
            api.AddHandler(
                HTTPPath.Parse("/api/v1/tickets/doubleUses"),
                request => {

                    lock (stub.DoubleUses)
                    {

                        if (stub.RefuseDoubleUses.TryDequeue(out var refused))
                            return Task.FromResult(new HTTPResponse.Builder(request) {
                                                       HTTPStatusCode  = refused,
                                                       ContentType     = HTTPContentType.Text.PLAIN,
                                                       Content         = Encoding.UTF8.GetBytes("Not taken."),
                                                       Connection      = ConnectionType.Close
                                                   }.AsImmutable);

                        stub.DoubleUses.Add((request.GetHeaderField("Authorization"), JObject.Parse(request.HTTPBodyAsUTF8String ?? "{}")));

                    }

                    return Task.FromResult(new HTTPResponse.Builder(request) {
                                               HTTPStatusCode  = HTTPStatusCode.OK,
                                               ContentType     = HTTPContentType.Application.JSON_UTF8,
                                               Content         = Encoding.UTF8.GetBytes(new JObject(new JProperty("ticketId", ChargingTickets.TicketId), new JProperty("revoked", 0)).ToString()),
                                               Connection      = ConnectionType.Close
                                           }.AsImmutable);

                },
                HTTPMethod.POST
            );

            // The ticket issuers and the status list, for anybody.
            api.AddHandler(
                HTTPPath.Parse("/api/v1/tickets/issuers"),
                request => Task.FromResult(stub.Issuers is JObject issuers
                                               ? new HTTPResponse.Builder(request) {
                                                     HTTPStatusCode  = HTTPStatusCode.OK,
                                                     ContentType     = HTTPContentType.Application.JSON_UTF8,
                                                     Content         = Encoding.UTF8.GetBytes(issuers.ToString()),
                                                     Connection      = ConnectionType.Close
                                                 }.AsImmutable
                                               : new HTTPResponse.Builder(request) {
                                                     HTTPStatusCode  = HTTPStatusCode.NotFound,
                                                     Connection      = ConnectionType.Close
                                                 }.AsImmutable),
                HTTPMethod.GET
            );

            api.AddHandler(
                HTTPPath.Parse("/api/v1/tickets/status"),
                request => Task.FromResult(stub.Status is Byte[] status
                                               ? new HTTPResponse.Builder(request) {
                                                     HTTPStatusCode  = HTTPStatusCode.OK,
                                                     ContentType     = HTTPContentType.Application.OCTETSTREAM,
                                                     Content         = status,
                                                     Connection      = ConnectionType.Close
                                                 }.AsImmutable
                                               : new HTTPResponse.Builder(request) {
                                                     HTTPStatusCode  = HTTPStatusCode.NotFound,
                                                     Connection      = ConnectionType.Close
                                                 }.AsImmutable),
                HTTPMethod.GET
            );

            await server.Start();

            return stub;

        }


        /// <summary>
        /// A card of this EMSP, as OCPI 2.3.0 writes its token.
        /// </summary>
        public static JObject Card(String UID, String Whitelist = "ALLOWED", Boolean Valid = true)

            => new (
                   new JProperty("country_code",  "DE"),
                   new JProperty("party_id",      "GDF"),
                   new JProperty("uid",           UID),
                   new JProperty("type",          "RFID"),
                   new JProperty("contract_id",   "DE-GDF-C12345678-X"),
                   new JProperty("issuer",        "Stub EMSP"),
                   new JProperty("valid",         Valid),
                   new JProperty("whitelist",     Whitelist),
                   new JProperty("last_updated",  DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
               );


        private static HTTPResponse JSON(HTTPRequest Request, JToken? Data, Int32 StatusCode = 1000, String StatusMessage = "OK")

            => new HTTPResponse.Builder(Request) {
                   HTTPStatusCode  = HTTPStatusCode.OK,
                   ContentType     = HTTPContentType.Application.JSON_UTF8,
                   Content         = Encoding.UTF8.GetBytes(
                                         new JObject(
                                             new JProperty("data",            Data),
                                             new JProperty("status_code",     StatusCode),
                                             new JProperty("status_message",  StatusMessage),
                                             new JProperty("timestamp",       DateTimeOffset.UtcNow.ToString("o"))
                                         ).ToString()
                                     ),
                   Connection      = ConnectionType.Close
               }.AsImmutable;


        public async ValueTask DisposeAsync()
        {
            await server.Stop();
            port.Dispose();
        }

    }

    #endregion

    #region AnotherStation

    /// <summary>
    /// A second charging station, beside the one of the fixture: a plain
    /// WebSocket that says what the test tells it, and reads whatever it is
    /// answered.
    /// </summary>
    internal sealed class AnotherStation : IAsyncDisposable
    {

        private const String ThePassword = "another-password-long-enough-for-ocpp";

        private readonly ClientWebSocket          socket  = new();
        private readonly CancellationTokenSource  stop    = new();
        private          Task?                    reading;

        public static async Task<AnotherStation> Connect(CSMS CSMS, String Name, String Subprotocol = "ocpp2.1")
        {

            Assert.That(CSMS.WebSocketLogins.TrySetPasswordAuthentication(User_Id.Parse(Name), ThePassword, null, null, out var error), Is.True, error);

            var station = new AnotherStation();

            station.socket.Options.AddSubProtocol(Subprotocol);
            station.socket.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Name}:{ThePassword}")));

            await station.socket.ConnectAsync(new Uri($"ws://127.0.0.1:{CSMS.OCPPServerSettings.TCPPort}"), CancellationToken.None);

            station.reading = Task.Run(station.Read);

            for (var i = 0; i < 50 && !CSMS.IsConnected(Name); i++)
                await Task.Delay(100);

            Assert.That(CSMS.IsConnected(Name), Is.True, $"the station '{Name}' never counted as connected");

            return station;

        }

        public Task Send(JArray Frame)

            => socket.SendAsync(Encoding.UTF8.GetBytes(Frame.ToString(Newtonsoft.Json.Formatting.None)),
                                WebSocketMessageType.Text,
                                true,
                                stop.Token);

        private async Task Read()
        {

            var buffer = new Byte[1 << 16];

            try
            {
                while (!stop.IsCancellationRequested && socket.State == WebSocketState.Open)
                    if ((await socket.ReceiveAsync(buffer, stop.Token)).MessageType == WebSocketMessageType.Close)
                        return;
            }
            catch (Exception)
            { }

        }

        public async ValueTask DisposeAsync()
        {

            stop.Cancel();

            try { socket.Abort(); }                        catch { }
            try { if (reading is not null) await reading; } catch { }

            socket.Dispose();
            stop.Dispose();

        }

    }

    #endregion


    /// <summary>
    /// The charging tickets a station of OCPP 2.1 started on - white paper
    /// "Charging Tickets" 0.4, section 10.9: kept with their evidence, a
    /// ticket started on twice said, and every transaction that ended a
    /// charge detail record for the EMSP that issued the ticket.
    /// </summary>
    [TestFixture]
    public class ChargingTicketTests : AConnectedStationTests
    {

        #region (override) Configuration

        protected override JObject Configuration
            => ChargingTickets.Configuration(base.Configuration);

        #endregion

        #region (private) AtLOC1(EVSEs)

        /// <summary>
        /// The station cs001 at the location LOC1, with the given EVSEs made.
        /// </summary>
        private async Task AtLOC1(params Int32[] EVSEs)
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            foreach (var evse in EVSEs)
            {

                await SendToTheCSMS(ChargingTickets.StatusNotification(evse));

                await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", $"cs001-{evse}") is not null,
                                                $"The EVSE {evse} of the station was not made.");

            }

        }

        #endregion


        #region ATicketTransactionIsKeptAndItsCDRSentToItsEMSP()

        /// <summary>
        /// A transaction started with a ticket is kept from its start, with the
        /// EMSP, the EVSE and the evidence the station sent; when it ends, its
        /// charge detail record is POSTed to the EMSP: of the type APP_USER,
        /// uid and contract_id the full id of the ticket.
        /// </summary>
        [Test]
        public async Task ATicketTransactionIsKeptAndItsCDRSentToItsEMSP()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1(1);

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0,  1_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is not null,
                                            "The transaction of the ticket was not kept.");

            var use = CSMS.TicketUseOf("cs001", "T1")!;

            Assert.Multiple(() => {
                Assert.That(use.IdToken,                              Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(use.EMSP,                                 Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(use.Offline,                              Is.True);
                Assert.That(use.EVSEId,                               Is.EqualTo(1));
                Assert.That(use.Evidence?.Value<String>("ticket"),    Is.EqualTo("o2F2AmN0eXBuQ2hhcmdpbmdUaWNrZXQ"), "The ticket in the customData was not kept as the evidence.");
                Assert.That(use.CDRState,                             Is.Null, "A transaction that runs has no charge detail record.");
            });

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Updated", "T1", 1,  6_000));
            await SendToTheCSMS(ChargingTickets.TransactionEvent("Ended",   "T1", 2, 11_000));

            await StationsAtLocations.Until(() => use.CDRState == TicketCDRStates.Sent,
                                            $"The charge detail record was not taken by the EMSP: {use.CDRState} {use.CDRProblem}");

            JObject cdr;

            lock (emsp.CDRs)
                cdr = emsp.CDRs.Single();

            Assert.Multiple(() => {

                Assert.That(use.EnergyWh,                                                   Is.EqualTo(10_000));

                Assert.That(cdr["cdr_token"]?.Value<String>("type"),                        Is.EqualTo("APP_USER"));
                Assert.That(cdr["cdr_token"]?.Value<String>("uid"),                         Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(cdr["cdr_token"]?.Value<String>("contract_id"),                 Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(cdr["cdr_token"]?.Value<String>("country_code"),                Is.EqualTo("DE"));
                Assert.That(cdr["cdr_token"]?.Value<String>("party_id"),                    Is.EqualTo("GDF"));
                Assert.That(cdr.Value<String>("auth_method"),                               Is.EqualTo("WHITELIST"));
                Assert.That(cdr["cdr_location"]?.Value<String>("id"),                       Is.EqualTo("LOC1"));
                Assert.That(cdr["cdr_location"]?.Value<String>("evse_uid"),                 Is.EqualTo("cs001-1"));
                Assert.That(cdr.Value<Decimal>("total_energy"),                             Is.EqualTo(10m));
                Assert.That(cdr.Value<String>("id"),                                        Is.EqualTo(OCPIv2_3_0.TicketCDRIdOf(use)));

                // The page reads it as one of the operator's.
                Assert.That(StationsAtLocations.Of(CSMS).CDRs.Select(json => json.Value<String>("id")),
                            Does.Contain(OCPIv2_3_0.TicketCDRIdOf(use)));

            });

        }

        #endregion

        #region (private) TariffsAtLOC1()

        /// <summary>
        /// Two tariffs of this CSMS, VAT included: TICKET of 49 cents a kWh,
        /// named by the connector of the EVSE cs001-1, and CHEAP of 39 cents,
        /// named by none.
        /// </summary>
        private Task TariffsAtLOC1()
            => TariffsAtLOC1(CSMS);

        internal static async Task TariffsAtLOC1(CSMS CSMS)
        {

            var common = StationsAtLocations.Of(CSMS).CommonAPI;

            foreach (var (id, price) in new[] { ("TICKET", 0.49m), ("CHEAP", 0.39m) })
            {

                var added = await common.AddTariff(
                                      new V.Tariff(
                                          CSMS.PartyId.CountryCode,
                                          CSMS.PartyId.PartyId,
                                          Tariff_Id.Parse(id),
                                          Currency.EUR,
                                          [ new V.TariffElement(new V.PriceComponent(TariffDimension.ENERGY, price, 19m)) ],
                                          V.TaxIncluded.Yes,
                                          TariffType.REGULAR
                                      )
                                  );

                Assert.That(added.IsSuccess, Is.True, added.ErrorResponse);

            }

            Assert.That(common.TryGetLocation(CSMS.PartyId, Location_Id.Parse("LOC1"), out var location), Is.True);
            Assert.That(location!.TryGetEVSE(EVSE_UId.Parse("cs001-1"), out var evse),                     Is.True);

            var now        = DateTimeOffset.UtcNow;
            var connector  = evse!.Connectors.First();
            var builder    = evse.ToBuilder();

            builder.Connectors.Clear();
            builder.Connectors.Add(new V.Connector(connector.Id,
                                                   connector.Standard,
                                                   connector.Format,
                                                   connector.PowerType,
                                                   connector.MaxVoltage,
                                                   connector.MaxAmperage,
                                                   connector.MaxElectricPower,
                                                   TariffIds:    [ Tariff_Id.Parse("TICKET") ],
                                                   Created:      connector.Created,
                                                   LastUpdated:  now));
            builder.LastUpdated = now;

            var changed = await common.AddOrUpdateEVSE(location, builder.ToImmutable(out _)!);

            Assert.That(changed.IsSuccess, Is.True, changed.ErrorResponse);

        }

        #endregion

        #region (private static) At(Message, Timestamp, TriggerReason = null, TariffId = null, Signed = null)

        /// <summary>
        /// A TransactionEvent of OCPP 2.1 at the given moment - its meter read
        /// then -, with another trigger reason, the tariff the station says it
        /// changed to and the document its meter signed, where given.
        /// </summary>
        internal static JArray At(JArray          Message,
                                 DateTimeOffset  Timestamp,
                                 String?         TriggerReason  = null,
                                 String?         TariffId       = null,
                                 String?         Signed         = null,
                                 Byte[]?         PublicKey      = null)
        {

            var payload   = (JObject) Message[3]!;
            var at        = Timestamp.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

            payload["timestamp"]                  = at;
            payload["meterValue"]![0]!["timestamp"] = at;

            if (TriggerReason is not null)
                payload["triggerReason"] = TriggerReason;

            if (TariffId is not null)
                ((JObject) payload["transactionInfo"]!).Add("tariffId", TariffId);

            if (Signed is not null)
            {

                var signed = new JObject(
                                 new JProperty("signedMeterData",  Convert.ToBase64String(Encoding.UTF8.GetBytes(Signed))),
                                 new JProperty("encodingMethod",   "OCMF")
                             );

                if (PublicKey is not null)
                    signed.Add("publicKey", Convert.ToBase64String(PublicKey));

                ((JObject) payload["meterValue"]![0]!["sampledValue"]![0]!).Add("signedMeterValue", signed);

            }

            return Message;

        }

        #endregion

        #region ATicketCharge_GivenAnotherTariff_HasAChargingPeriodForEach()

        /// <summary>
        /// A charge started with a ticket is given a cheaper tariff by hand
        /// half way: the station takes it, its meter signs a reading at the
        /// change ("T"), and the charge detail record has a charging period
        /// for each tariff, cut at that reading - 5 kWh at 49 cents, 5 kWh at
        /// 39 cents. The charges under way show it as one of a ticket.
        /// </summary>
        [Test]
        public async Task ATicketCharge_GivenAnotherTariff_HasAChargingPeriodForEach()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1(1);
            await TariffsAtLOC1();

            var start   = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 7200);
            var change  = start + TimeSpan.FromMinutes(30);
            var end     = start + TimeSpan.FromHours(1);

            static String OCMFTime(DateTimeOffset At) => At.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss");

            var (document, publicKey) = SignedOCMF.Of((OCMFTime(start),  "B",  1m),
                                                      (OCMFTime(change), "T",  6m),
                                                      (OCMFTime(end),    "E", 11m));

            OnCall = (action, payload, n) => action == "ChangeTransactionTariff"
                                                 ? [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ]
                                                 : [];

            await SendToTheCSMS(At(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000), start));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is not null,
                                            "The transaction of the ticket was not kept.");

            var use     = CSMS.TicketUseOf("cs001", "T1")!;
            var byHand  = await CSMS.ChangeTransactionTariff("cs001", "T1", "CHEAP", "test");

            Assert.That(byHand.Taken, Is.True, byHand.Description);

            var underWay = CSMS.ChargesUnderWayJSON()["charges"]!.Single(charge => charge.Value<String>("transactionId") == "T1");

            Assert.Multiple(() => {
                Assert.That(underWay.Value<String>("paidBy"),    Is.EqualTo("ticket"));
                Assert.That(underWay.Value<String>("tariffId"),  Is.EqualTo("CHEAP"));
                Assert.That(underWay["changes"]?.Count(),        Is.EqualTo(1));
            });

            await SendToTheCSMS(At(ChargingTickets.TransactionEvent("Updated", "T1", 1,  6_000), change, TriggerReason: "TariffChanged", TariffId: use.TariffChanges.Single().TariffId));

            await StationsAtLocations.Until(() => use.TariffChanges.Single().ReadAt.HasValue,
                                            "The reading at the change was never kept.");

            await SendToTheCSMS(At(ChargingTickets.TransactionEvent("Ended",   "T1", 2, 11_000), end, Signed: document, PublicKey: publicKey));

            await StationsAtLocations.Until(() => use.CDRState == TicketCDRStates.Sent,
                                            $"The charge detail record was not taken by the EMSP: {use.CDRState} {use.CDRProblem}");

            JObject cdr;

            lock (emsp.CDRs)
                cdr = emsp.CDRs.Single();

            var periods = cdr["charging_periods"]!.ToArray();

            Assert.Multiple(() => {

                Assert.That(use.SignedMeterData,                                              Is.EqualTo(document));

                Assert.That(periods,                                                          Has.Length.EqualTo(2), cdr.ToString());
                Assert.That(periods[0].Value<DateTime>("start_date_time"),                    Is.EqualTo(start. UtcDateTime));
                Assert.That(periods[0].Value<String>("tariff_id"),                            Is.EqualTo("TICKET"));
                Assert.That(periods[0]["dimensions"]!.Single(d => d.Value<String>("type") == "ENERGY").Value<Decimal>("volume"), Is.EqualTo(5m));
                Assert.That(periods[1].Value<DateTime>("start_date_time"),                    Is.EqualTo(change.UtcDateTime));
                Assert.That(periods[1].Value<String>("tariff_id"),                            Is.EqualTo("CHEAP"));
                Assert.That(periods[1]["dimensions"]!.Single(d => d.Value<String>("type") == "ENERGY").Value<Decimal>("volume"), Is.EqualTo(5m));
                Assert.That(periods[1]["dimensions"]!.Single(d => d.Value<String>("type") == "TIME").  Value<Decimal>("volume"), Is.EqualTo(0.5m));

                Assert.That(cdr["tariffs"]!.Select(tariff => tariff.Value<String>("id")),     Is.EquivalentTo(new[] { "TICKET", "CHEAP" }));
                Assert.That(cdr["total_cost"]!.Value<Decimal>("before_taxes") +
                            (cdr["total_cost"]!["taxes"]?.Sum(tax => tax.Value<Decimal>("amount")) ?? 0m), Is.EqualTo(4.40m).Within(0.000001m), cdr["total_cost"]!.ToString());
                Assert.That(cdr.Value<String>("remark"),                                      Is.Null);

            });

        }

        #endregion

        #region ATicketStartedAtTwoStationsIsSaid()

        /// <summary>
        /// One ticket in transactions of two stations: said in the log, handed
        /// to whoever listens, on the JSON API - and each use names the other.
        /// </summary>
        [Test]
        public async Task ATicketStartedAtTwoStationsIsSaid()
        {

            var told = new List<TicketUsedTwice>();

            CSMS.OnTicketUsedTwice += twice => {
                lock (told)
                    told.Add(twice);
                return Task.CompletedTask;
            };

            await AtLOC1(1);

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is not null,
                                            "The transaction of the ticket at cs001 was not kept.");

            Assert.That(CSMS.TicketsUsedTwice, Is.Empty, "One use is no use twice.");

            await using var cs002 = await AnotherStation.Connect(CSMS, "cs002");

            await cs002.Send(ChargingTickets.TransactionEvent("Started", "T7", 0, 50_000));

            await StationsAtLocations.Until(() => { lock (told) return told.Count == 1; },
                                            "Nobody was told of the ticket started on twice.");

            using var admin  = await SignedIn();
            var json         = await GetJSON(admin, "/api/v1/charging-tickets/uses?twice=true");

            Assert.Multiple(() => {

                Assert.That(told[0].TicketId,                                    Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(told[0].EMSP,                                        Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(told[0].Uses.Select(use => use.Key),                 Is.EqualTo(new[] { "cs001/T1", "cs002/T7" }));

                Assert.That(CSMS.TicketUseOf("cs001", "T1")?.UsedAlsoIn,         Is.EqualTo(new[] { "cs002/T7" }));
                Assert.That(CSMS.TicketUseOf("cs002", "T7")?.UsedAlsoIn,         Is.EqualTo(new[] { "cs001/T1" }));

                Assert.That(json["usedTwice"]?[0]?.Value<String>("ticketId"),    Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(json["usedTwice"]?[0]?["uses"]?.Count(),             Is.EqualTo(2));
                Assert.That(json["usedTwice"]?[0]?["uses"]?[0]?["evidence"],     Is.Null, "The list shows the evidence.");

                Assert.That(CSMS.Log.Recent(500).Select(entry => entry.Message),
                            Has.Some.StartsWith("The charging ticket 3f2a91c0... of DE*GDF was started on 2 times: 'T1' of 'cs001'"));

            });

        }

        #endregion

        #region TheEMSPIsToldOfATicketStartedTwice()

        /// <summary>
        /// The EMSP that issued a ticket started on twice is told, on its own
        /// API, by the token it handed out - and told again of a third start.
        /// </summary>
        [Test]
        public async Task TheEMSPIsToldOfATicketStartedTwice()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1(1);

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is not null,
                                            "The transaction of the ticket at cs001 was not kept.");

            await using var cs002 = await AnotherStation.Connect(CSMS, "cs002");

            await cs002.Send(ChargingTickets.TransactionEvent("Started", "T7", 0, 50_000));

            await StationsAtLocations.Until(() => { lock (emsp.DoubleUses) return emsp.DoubleUses.Count == 1; },
                                            "The EMSP was not told of the ticket started on twice.");

            var (authorization, report) = emsp.DoubleUses[0];
            var first                   = report["uses"]?[0] as JObject;

            Assert.Multiple(() => {

                Assert.That(authorization,                               Is.EqualTo("Token " + Convert.ToBase64String(Encoding.UTF8.GetBytes(StubEMSP.Token))));

                Assert.That(report.Value<String>("ticketId"),            Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(report.Value<String>("emsp"),                Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(report["uses"]?.Select(use => use.Value<String>("stationId")),
                                                                         Is.EqualTo(new[] { "cs001", "cs002" }));

                Assert.That(first?.Value<String>("countryCode"),         Is.EqualTo(CSMS.PartyId.CountryCode.ToString()));
                Assert.That(first?.Value<String>("partyId"),             Is.EqualTo(CSMS.PartyId.PartyId.    ToString()));
                Assert.That(first?.Value<String>("locationId"),          Is.EqualTo("LOC1"));
                Assert.That(first?.Value<String>("evseUId"),             Is.EqualTo("cs001-1"));
                Assert.That(first?.Value<String>("transactionId"),       Is.EqualTo("T1"));
                Assert.That(first?["start"],                             Is.Not.Null);
                Assert.That(first?["idTagShort"],                        Is.Null, "A start of OCPP 2.1 names the full id.");
                Assert.That(first?["evidence"],                          Is.Not.Null, "The evidence is not sent.");

                // cs002 stands at no location.
                Assert.That(report["uses"]?[1]?["locationId"],           Is.Null);

            });

            // The EMSP has the report before the CSMS has its answer.
            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1")?.TwiceReported is not null &&
                                                  CSMS.TicketUseOf("cs002", "T7")?.TwiceReported is not null,
                                            "The CSMS did not keep that the EMSP was told.");

            await cs002.Send(ChargingTickets.TransactionEvent("Started", "T8", 0, 60_000));

            await StationsAtLocations.Until(() => { lock (emsp.DoubleUses) return emsp.DoubleUses.Count == 2; },
                                            "The EMSP was not told of the third start.");

            Assert.That(emsp.DoubleUses[1].Report["uses"]?.Select(use => use.Value<String>("transactionId")),
                        Is.EqualTo(new[] { "T1", "T7", "T8" }));

        }

        #endregion


        #region (private) TakeTicketIssuers() / TicketCalls()

        /// <summary>
        /// The station takes what it is given of the EMSPs' tickets.
        /// </summary>
        private void TakeTicketIssuers()
        {
            OnCall = (action, payload, n) => action is "SetTicketIssuers" or "SetTicketStatus"
                                                 ? [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ]
                                                 : [];
        }

        /// <summary>
        /// The SetTicketIssuers and SetTicketStatus the station got, in order.
        /// </summary>
        private List<JArray> TicketCalls()
            => [.. Calls.Where(call => call[2]?.Value<String>() is "SetTicketIssuers" or "SetTicketStatus")];

        #endregion

        #region TheStationIsGivenTheTicketIssuersAndTheStatusListOfTheEMSP()

        /// <summary>
        /// The EMSP peered over OCPI gives its ticket issuers and its status
        /// list: the station is given the issuers, and then the list as the
        /// EMSP signed it (section 10.11) - once; asked again, only what
        /// changed.
        /// </summary>
        [Test]
        public async Task TheStationIsGivenTheTicketIssuersAndTheStatusListOfTheEMSP()
        {

            TakeTicketIssuers();

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await CSMS.FetchTicketIssuersNow();

            await StationsAtLocations.Until(() => TicketCalls().Count == 2,
                                            "The station was not given the issuers and the status list.");

            var calls = TicketCalls();
            var held  = CSMS.TicketIssuers.Single();
            var shown = CSMS.TicketIssuersJSON()["emsps"]?[0] as JObject;

            Assert.Multiple(() => {

                Assert.That(calls[0][2]!.Value<String>(),                          Is.EqualTo("SetTicketIssuers"), "The issuers come first: the list is checked by them.");
                Assert.That(calls[0][3]!["emsp"]?.Value<String>(),                 Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(calls[0][3]!["issuers"]?.Count(),                      Is.EqualTo(1));
                Assert.That(calls[0][3]!["issuers"]?[0]?["algorithm"]?.Value<String>(), Is.EqualTo("ML-DSA-44-Ed25519"));
                Assert.That(calls[0][3]!["issuers"]?[0]?["kid"]?.      Value<String>(), Is.EqualTo(ChargingTickets.IssuerKeyId));
                Assert.That(calls[0][3]!["issuers"]?[0]?["pem"]?.      Value<String>(), Is.EqualTo(ChargingTickets.IssuerPEM));

                Assert.That(calls[1][2]!.Value<String>(),                          Is.EqualTo("SetTicketStatus"));
                Assert.That(calls[1][3]!["emsp"]?.Value<String>(),                 Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(calls[1][3]!["status"]?.Value<String>(),               Is.EqualTo(Convert.ToBase64String(ChargingTickets.StatusList())), "The list is not passed on as the EMSP signed it.");

                Assert.That(held.EMSP,                                             Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(held.StatusLifetime,                                   Is.EqualTo(TimeSpan.FromDays(1)));
                Assert.That(held.Problem,                                          Is.Null);
                Assert.That(held.NextFetch,                                        Is.GreaterThan(DateTimeOffset.UtcNow.AddHours(5)), "A quarter of a day, at most six hours.");

                Assert.That(shown?["issuers"]?[0]?["pem"],                         Is.Null, "The page shows no certificates.");
                Assert.That(shown?["stations"]?[0]?["station"]?.Value<String>(),   Is.EqualTo("cs001"));
                Assert.That(shown?["stations"]?[0]?["status"]?.Value<Boolean>(),   Is.True);

            });

            // Asked again, nothing changed: nothing given again.
            await CSMS.FetchTicketIssuersNow();
            await Task.Delay(500);

            Assert.That(TicketCalls().Count, Is.EqualTo(2), "The station was given again what it has.");

            // A new list: only it.
            emsp.Status = ChargingTickets.StatusList(2);

            await CSMS.FetchTicketIssuersNow();

            await StationsAtLocations.Until(() => TicketCalls().Count == 3,
                                            "The station was not given the new status list.");

            Assert.Multiple(() => {
                Assert.That(TicketCalls()[2][2]!.Value<String>(),            Is.EqualTo("SetTicketStatus"));
                Assert.That(TicketCalls()[2][3]!["status"]?.Value<String>(), Is.EqualTo(Convert.ToBase64String(ChargingTickets.StatusList(2))));
            });

        }

        #endregion

        #region AStationThatRegistersIsGivenThemAgain()

        /// <summary>
        /// A station that registers may have forgotten what it was given: it is
        /// given the issuers and the list again.
        /// </summary>
        [Test]
        public async Task AStationThatRegistersIsGivenThemAgain()
        {

            TakeTicketIssuers();

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await CSMS.FetchTicketIssuersNow();

            await StationsAtLocations.Until(() => TicketCalls().Count == 2,
                                            "The station was not given the issuers and the status list.");

            var booted = await AskTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "BootNotification", new JObject(
                                              new JProperty("reason",           "PowerUp"),
                                              new JProperty("chargingStation",  new JObject(
                                                  new JProperty("model",       "Test"),
                                                  new JProperty("vendorName",  "OpenChargingCloud")
                                              ))
                                          )));

            Assert.That(booted[2]?["status"]?.Value<String>(), Is.EqualTo("Accepted"), booted.ToString());

            await StationsAtLocations.Until(() => TicketCalls().Count == 4,
                                            "The station that registered was not given them again.");

            Assert.That(TicketCalls().Skip(2).Select(call => call[2]!.Value<String>()),
                        Is.EqualTo(new[] { "SetTicketIssuers", "SetTicketStatus" }));

        }

        #endregion

        #region AnEMSPThatNamesAnotherPartyIsNotBelieved()

        /// <summary>
        /// An EMSP whose issuers name another party than its own of OCPI: they
        /// are not taken - whose they are, the peering says -, and nothing is
        /// given; why is shown.
        /// </summary>
        [Test]
        public async Task AnEMSPThatNamesAnotherPartyIsNotBelieved()
        {

            TakeTicketIssuers();

            await using var emsp = await StubEMSP.Start();

            emsp.Issuers = ChargingTickets.Issuers("DE*XYZ");

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await CSMS.FetchTicketIssuersNow();
            await Task.Delay(500);

            var held = CSMS.TicketIssuers.Single();

            Assert.Multiple(() => {
                Assert.That(TicketCalls(),   Is.Empty, "The station was given issuers of another party.");
                Assert.That(held.EMSP,       Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(held.Issuers,    Is.Empty);
                Assert.That(held.Fetched,    Is.Null);
                Assert.That(held.Problem,    Does.Contain("DE*XYZ"));
                Assert.That(held.NextFetch,  Is.LessThan(DateTimeOffset.UtcNow.AddMinutes(2)), "It is asked again as a charge detail record is sent again.");
            });

        }

        #endregion

        #region AnIssuerThatIsOverIsLeftOut()

        /// <summary>
        /// An issuer whose certificate is over is not given: a station believes
        /// one until its notAfter, and not after.
        /// </summary>
        [Test]
        public async Task AnIssuerThatIsOverIsLeftOut()
        {

            TakeTicketIssuers();

            await using var emsp = await StubEMSP.Start();

            emsp.Issuers = ChargingTickets.Issuers(ChargingTickets.EMSP, ChargingTickets.Issuer("00FF", DateTimeOffset.UtcNow.AddDays(-1)));

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await CSMS.FetchTicketIssuersNow();

            await StationsAtLocations.Until(() => TicketCalls().Count == 2,
                                            "The station was not given the issuers and the status list.");

            Assert.That(TicketCalls()[0][3]!["issuers"]?.Select(issuer => issuer["kid"]?.Value<String>()),
                        Is.EqualTo(new[] { ChargingTickets.IssuerKeyId }));

        }

        #endregion

        #region TheReportGoesBesideTheVersionsOfTheEMSP(VersionsURL, Expected)

        /// <summary>
        /// The EMSP is told at its versions URL without the "/ext/versions" it
        /// ends in - behind a reverse proxy with its path -, and otherwise at
        /// its scheme, host and port.
        /// </summary>
        [TestCase("https://example.org/emsp/ext/versions",   "https://example.org/emsp/api/v1/tickets/doubleUses")]
        [TestCase("https://example.org/emsp/ext/versions/",  "https://example.org/emsp/api/v1/tickets/doubleUses")]
        [TestCase("http://127.0.0.1:8080/ext/versions",      "http://127.0.0.1:8080/api/v1/tickets/doubleUses")]
        [TestCase("http://127.0.0.1:8080/versions",          "http://127.0.0.1:8080/api/v1/tickets/doubleUses")]
        [TestCase("https://example.org/ocpi/versions",       "https://example.org/api/v1/tickets/doubleUses")]
        [TestCase("ftp://example.org/ext/versions",          null)]
        [TestCase("not a URL",                               null)]
        public void TheReportGoesBesideTheVersionsOfTheEMSP(String VersionsURL, String? Expected)
        {
            Assert.That(OCPIv2_3_0.TicketReportURLOf(VersionsURL)?.ToString(), Is.EqualTo(Expected));
        }

        #endregion

        #region AReportTheEMSPDidNotTakeIsSentAgain()

        /// <summary>
        /// A report the EMSP did not take is sent again once it is time to -
        /// and one it cannot read, or of a ticket it did not issue, not.
        /// </summary>
        [Test]
        public async Task AReportTheEMSPDidNotTakeIsSentAgain()
        {

            await using var emsp = await StubEMSP.Start();

            emsp.RefuseDoubleUses.Enqueue(HTTPStatusCode.ServiceUnavailable);

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1(1);

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is not null,
                                            "The transaction of the ticket at cs001 was not kept.");

            await using var cs002 = await AnotherStation.Connect(CSMS, "cs002");

            await cs002.Send(ChargingTickets.TransactionEvent("Started", "T7", 0, 50_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is { TwiceReportAttempts: 1 },
                                            "The report was not sent.");

            var use = CSMS.TicketUseOf("cs001", "T1")!;

            Assert.Multiple(() => {
                Assert.That(use.TwiceReported,       Is.Null);
                Assert.That(use.TwiceReportProblem,  Does.Contain("503"));
                Assert.That(use.NextTwiceReport,     Is.GreaterThan(DateTimeOffset.UtcNow));
            });

            // Time to send it again.
            use.NextTwiceReport = DateTimeOffset.UtcNow.AddSeconds(-1);

            await CSMS.SweepTicketUsesNow();

            Assert.Multiple(() => {
                Assert.That(use.TwiceReported,  Is.Not.Null, use.TwiceReportProblem);
                Assert.That(emsp.DoubleUses,    Has.Count.EqualTo(1));
            });

            // A third start, of a ticket the EMSP says it did not issue: not sent again.
            emsp.RefuseDoubleUses.Enqueue(HTTPStatusCode.NotFound);

            await cs002.Send(ChargingTickets.TransactionEvent("Started", "T8", 0, 60_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs002", "T8") is { TwiceReportAttempts: 1 },
                                            "The report of the third start was not sent.");

            var third = CSMS.TicketUseOf("cs002", "T8")!;

            Assert.Multiple(() => {
                Assert.That(third.TwiceReportProblem,  Does.Contain("404"));
                Assert.That(third.NextTwiceReport,     Is.Null, "It is sent again.");
            });

        }

        #endregion

        #region ACDRTheEMSPDidNotTakeIsSentAgain()

        /// <summary>
        /// A charge detail record the EMSP did not take stays pending, with why,
        /// and is sent again once it is time to.
        /// </summary>
        [Test]
        public async Task ACDRTheEMSPDidNotTakeIsSentAgain()
        {

            await using var emsp = await StubEMSP.Start();

            emsp.Refuse = 1;

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1(1);

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000));
            await SendToTheCSMS(ChargingTickets.TransactionEvent("Ended",   "T1", 1, 3_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is { CDRAttempts: 1 },
                                            "The charge detail record was not sent.");

            var use = CSMS.TicketUseOf("cs001", "T1")!;

            Assert.Multiple(() => {
                Assert.That(use.CDRState,        Is.EqualTo(TicketCDRStates.Pending));
                Assert.That(use.CDRProblem,      Does.Contain("Not now."));
                Assert.That(use.NextCDRAttempt,  Is.GreaterThan(DateTimeOffset.UtcNow));
            });

            // Time to send it again.
            use.NextCDRAttempt = DateTimeOffset.UtcNow.AddSeconds(-1);

            await CSMS.SweepTicketUsesNow();

            Assert.Multiple(() => {
                Assert.That(use.CDRState,  Is.EqualTo(TicketCDRStates.Sent), use.CDRProblem);
                Assert.That(emsp.CDRs,     Has.Count.EqualTo(1));

                // Sent twice, and kept once.
                Assert.That(StationsAtLocations.Of(CSMS).CDRs.Count(json => json.Value<String>("id") == OCPIv2_3_0.TicketCDRIdOf(use)),
                            Is.EqualTo(1));
            });

        }

        #endregion

        #region AnEndThatWaitedForTheKey_IsRecordedAfterARestart()

        /// <summary>
        /// The CSMS stops while the end of a use of a ticket waits for the key
        /// of the meter, as a crash leaves it: the use ended, its record not
        /// made. Started anew, its sweep asks the station again once it is
        /// back, and makes the record.
        /// </summary>
        [Test]
        public async Task AnEndThatWaitedForTheKey_IsRecordedAfterARestart()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1(1);

            var (document, spki) = SignedOCMF.OfECDSA(1, 11);

            var file   = Path.Combine(Directory, CSMS.ChargingTicketsDirectoryName, CSMS.TicketUsesFileName);
            var held   = new ManualResetEventSlim();
            var asked  = 0;

            OnCall = (action, payload, n) => {

                if (action != "GetVariables")
                    return [];

                Interlocked.Increment(ref asked);
                held.Wait(TimeSpan.FromSeconds(20));
                return [];

            };

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is not null,
                                            "The transaction of the ticket was not kept.");

            await SendToTheCSMS(At(ChargingTickets.TransactionEvent("Ended", "T1", 1, 11_000), DateTimeOffset.UtcNow, Signed: document));

            await StationsAtLocations.Until(() => Volatile.Read(ref asked) == 1, "The key was never asked for.");

            var crashed = File.ReadAllText(file);

            // The CSMS before lets it go without the key, and is started anew
            // with the file as it was.
            held.Set();

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1")?.CDRState == TicketCDRStates.Sent,
                                            "The use was not recorded before the restart.");

            lock (emsp.CDRs)
                emsp.CDRs.Clear();

            await RestartTheCSMS(WhileStopped: () => File.WriteAllText(file, crashed));

            Assert.That(CSMS.TicketUseOf("cs001", "T1")?.CDRState, Is.Null, "The use was read back with a record.");

            var askedAgain = 0;

            await ReconnectTheStation((action, payload, n) => {

                if (action != "GetVariables")
                    return [];

                Interlocked.Increment(ref askedAgain);

                var data = (JObject) payload["getVariableData"]![0]!;

                return [ new JArray(3, "{id}", new JObject(new JProperty("getVariableResult", new JArray(
                             new JObject(new JProperty("attributeStatus",  "Accepted"),
                                         new JProperty("component",        data["component"]),
                                         new JProperty("variable",         data["variable"]),
                                         new JProperty("attributeValue",   Convert.ToBase64String(Encoding.UTF8.GetBytes("oca:base16:asn1:" + spki)))))))) ];

            });

            await CSMS.SweepTicketUsesNow();

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1")?.CDRState == TicketCDRStates.Sent,
                                            $"The use was not recorded after the restart: {CSMS.TicketUseOf("cs001", "T1")?.CDRState} {CSMS.TicketUseOf("cs001", "T1")?.CDRProblem}");

            var use = CSMS.TicketUseOf("cs001", "T1")!;

            Assert.Multiple(() => {
                Assert.That(Volatile.Read(ref askedAgain),  Is.EqualTo(1), "The key was not asked for again once.");
                Assert.That(use.MeterPublicKey,             Is.EqualTo(spki).IgnoreCase);
                Assert.That(emsp.CDRs,                      Has.Count.EqualTo(1));
            });

        }

        #endregion

        #region AStationAtNoLocationIsNoCDR()

        /// <summary>
        /// A transaction of a station at no location is kept, and is no charge
        /// detail record: there is no place to name.
        /// </summary>
        [Test]
        public async Task AStationAtNoLocationIsNoCDR()
        {

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000));
            await SendToTheCSMS(ChargingTickets.TransactionEvent("Ended",   "T1", 1, 2_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1")?.CDRState is not null,
                                            "The end of the transaction was not heard.");

            var use = CSMS.TicketUseOf("cs001", "T1")!;

            Assert.Multiple(() => {
                Assert.That(use.CDRState,    Is.EqualTo(TicketCDRStates.None));
                Assert.That(use.CDRProblem,  Does.Contain("stands at no location"));
            });

        }

        #endregion

        #region AnotherIdTokenIsNoTicket()

        /// <summary>
        /// A transaction started with a card, or with an idToken of the type
        /// ChargingTicket that is no ticket's id, is not kept.
        /// </summary>
        [TestCase("ISO14443",        "04A2B3C4D5E6F7")]
        [TestCase("ChargingTicket",  "not-a-ticket-id")]
        public async Task AnotherIdTokenIsNoTicket(String Type, String IdToken)
        {

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000, IdToken: new JObject(
                                    new JProperty("idToken",  IdToken),
                                    new JProperty("type",     Type)
                                )));

            // Nothing to wait for: what is not kept never shows.
            await Task.Delay(1000);

            Assert.That(CSMS.TicketUses, Is.Empty);

        }

        #endregion

        #region TheUsesAreKeptBetweenStarts()

        /// <summary>
        /// The file of the uses holds what was kept, and is read back as it
        /// was written.
        /// </summary>
        [Test]
        public void TheUsesAreKeptBetweenStarts()
        {

            var path   = Path.Combine(Directory, "kept", "ticket-uses.json");
            var store  = new TicketUseStore(path);

            var use    = new TicketUse("cs001", "T1", "ocpp2.1", ChargingTickets.TicketId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(-30)) {
                             EMSP          = ChargingTickets.EMSP,
                             EVSEId        = 2,
                             ConnectorId   = 1,
                             Offline       = true,
                             Evidence      = ChargingTickets.Evidence(),
                             MeterStartWh  = 1_000,
                             MeterStopWh   = 4_500,
                             Ended         = DateTimeOffset.UtcNow,
                             CDRState      = TicketCDRStates.Pending,
                             CDRAttempts   = 2
                         };

            use.UsedAlsoIn.Add("cs002/T7");
            use.AddSample(new ChargeSample(use.Started, 0, true));

            store.Save([ use ]);

            var read = store.Load().Single();

            Assert.Multiple(() => {
                Assert.That(read.ToJSON().ToString(), Is.EqualTo(use.ToJSON().ToString()));
                Assert.That(read.EnergyWh,            Is.EqualTo(3_500));
            });

        }

        #endregion

    }


    /// <summary>
    /// A charging ticket a station of OCPP 1.6 started on, with the first 20
    /// characters of its id as the idTag: a ticket's only where a full id this
    /// CSMS knows begins with it.
    /// </summary>
    [TestFixture]
    public class ChargingTicketsOfOCPP16Tests : AConnectedStationTests
    {

        #region (override) Subprotocol / Configuration

        protected override String Subprotocol
            => "ocpp1.6";

        protected override JObject Configuration
            => ChargingTickets.Configuration(base.Configuration);

        #endregion

        #region (private) StartTransaction16(IdTag) / StopTransaction16(TransactionId, MeterStop)

        private Task StartTransaction16(String IdTag)

            => SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StartTransaction", new JObject(
                                 new JProperty("connectorId",  1),
                                 new JProperty("idTag",        IdTag),
                                 new JProperty("meterStart",   2_000),
                                 new JProperty("timestamp",    DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
                             )));

        private Task StopTransaction16(String TransactionId, Int32 MeterStop)

            => SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StopTransaction", new JObject(
                                 new JProperty("transactionId",  Int32.Parse(TransactionId)),
                                 new JProperty("meterStop",      MeterStop),
                                 new JProperty("timestamp",      DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                 new JProperty("reason",         "Local")
                             )));

        #endregion


        #region AnIdTagOfATicketKnownIsAUseOfIt()

        /// <summary>
        /// A ticket started at cs002 in OCPP 2.1, and with its first 20
        /// characters at cs001 in OCPP 1.6: one ticket started on twice, the
        /// EMSP of the first the EMSP of the second, and the charge detail
        /// record of the second with the full id.
        /// </summary>
        [Test]
        public async Task AnIdTagOfATicketKnownIsAUseOfIt()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                                    new JProperty("connectorId",  1),
                                    new JProperty("errorCode",    "NoError"),
                                    new JProperty("status",       "Available"),
                                    new JProperty("timestamp",    DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
                                )));

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1") is not null,
                                            "The EVSE of the station was not made.");

            await using var cs002 = await AnotherStation.Connect(CSMS, "cs002");

            await cs002.Send(ChargingTickets.TransactionEvent("Started", "T7", 0, 50_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs002", "T7") is not null,
                                            "The transaction of the ticket at cs002 was not kept.");

            await StartTransaction16(ChargingTickets.ShortId);

            await StationsAtLocations.Until(() => CSMS.TicketUses.Any(use => use.Station == "cs001"),
                                            "The transaction of OCPP 1.6 was not kept as one of the ticket.");

            var use16 = CSMS.TicketUses.Single(use => use.Station == "cs001");

            Assert.Multiple(() => {
                Assert.That(use16.Protocol,                                     Is.EqualTo("ocpp1.6"));
                Assert.That(use16.IdToken,                                      Is.EqualTo(ChargingTickets.ShortId));
                Assert.That(use16.EMSP,                                         Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(CSMS.TicketsUsedTwice.Single().TicketId,            Is.EqualTo(ChargingTickets.TicketId));
            });

            await StopTransaction16(use16.TransactionId, 9_000);

            await StationsAtLocations.Until(() => use16.CDRState == TicketCDRStates.Sent,
                                            $"The charge detail record was not taken by the EMSP: {use16.CDRState} {use16.CDRProblem}");

            JObject cdr;

            lock (emsp.CDRs)
                cdr = emsp.CDRs.Single();

            Assert.Multiple(() => {
                Assert.That(cdr["cdr_token"]?.Value<String>("uid"),          Is.EqualTo(ChargingTickets.TicketId), "The charge detail record names the shortened id, not the ticket's.");
                Assert.That(cdr["cdr_token"]?.Value<String>("contract_id"),  Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(cdr.Value<Decimal>("total_energy"),              Is.EqualTo(7m));
            });

        }

        #endregion

        #region AnIdTagOfNoTicketKnownIsNone()

        /// <summary>
        /// An idTag of 20 hexadecimal characters that no full id this CSMS
        /// knows begins with may be a card's UID: no ticket's.
        /// </summary>
        [Test]
        public async Task AnIdTagOfNoTicketKnownIsNone()
        {

            await StartTransaction16("0123456789abcdef0123");

            // Nothing to wait for: what is not kept never shows.
            await Task.Delay(1000);

            Assert.Multiple(() => {
                Assert.That(CSMS.TicketUses,        Is.Empty);
                Assert.That(CSMS.TicketsUsedTwice,  Is.Empty);
            });

        }

        #endregion

        #region AStationOfOCPP16IsGivenTheTicketIssuersAndTheStatusList()

        /// <summary>
        /// A station of OCPP 1.6 is given the issuers and the status list with
        /// the same two messages as one of OCPP 2.1 (section 10.11).
        /// </summary>
        [Test]
        public async Task AStationOfOCPP16IsGivenTheTicketIssuersAndTheStatusList()
        {

            OnCall = (action, payload, n) => action is "SetTicketIssuers" or "SetTicketStatus"
                                                 ? [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ]
                                                 : [];

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await CSMS.FetchTicketIssuersNow();

            List<JArray> calls() => [.. Calls.Where(call => call[2]?.Value<String>() is "SetTicketIssuers" or "SetTicketStatus")];

            await StationsAtLocations.Until(() => calls().Count == 2,
                                            "The station of OCPP 1.6 was not given the issuers and the status list.");

            Assert.Multiple(() => {
                Assert.That(calls()[0][2]!.Value<String>(),                           Is.EqualTo("SetTicketIssuers"));
                Assert.That(calls()[0][3]!["issuers"]?[0]?["kid"]?.Value<String>(),   Is.EqualTo(ChargingTickets.IssuerKeyId));
                Assert.That(calls()[1][2]!.Value<String>(),                           Is.EqualTo("SetTicketStatus"));
                Assert.That(calls()[1][3]!["status"]?.Value<String>(),                Is.EqualTo(Convert.ToBase64String(ChargingTickets.StatusList())));
            });

        }

        #endregion


        #region (private) Ask16(Action, Payload) / Authorize16(IdTag) / Started16(IdTag) / ExpiryOf(Answer) / AtLOC1()

        /// <summary>
        /// The station sends a CALL of OCPP 1.6, and gets the CSMS's answer.
        /// </summary>
        private async Task<JObject> Ask16(String Action, JObject Payload)
        {

            var answer = await AskTheCSMS(new JArray(2, Guid.NewGuid().ToString(), Action, Payload));

            Assert.That(answer[0]!.Value<Int32>(), Is.EqualTo(3), answer.ToString());

            return (JObject) answer[2]!;

        }

        private Task<JObject> Authorize16(String IdTag)

            => Ask16("Authorize", new JObject(
                         new JProperty("idTag",  IdTag)
                     ));

        private Task<JObject> Started16(String IdTag, JObject? CustomData = null)
        {

            var payload = new JObject(
                              new JProperty("connectorId",  1),
                              new JProperty("idTag",        IdTag),
                              new JProperty("meterStart",   2_000),
                              new JProperty("timestamp",    DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
                          );

            if (CustomData is not null)
                payload.Add("customData", CustomData);

            return Ask16("StartTransaction", payload);

        }

        private static String? StatusOf(JObject Answer)
            => Answer["idTagInfo"]?.Value<String>("status");

        /// <summary>
        /// Until when the station may keep the answer in its cache.
        /// </summary>
        private static DateTimeOffset ExpiryOf(JObject Answer)
        {

            var expiry = Answer["idTagInfo"]?["expiryDate"];

            Assert.That(expiry, Is.Not.Null, Answer.ToString());

            return expiry!.Type == JTokenType.Date
                       ? new DateTimeOffset(expiry.Value<DateTime>().ToUniversalTime())
                       : DateTimeOffset.Parse(expiry.Value<String>()!, System.Globalization.CultureInfo.InvariantCulture);

        }

        /// <summary>
        /// The station stands at LOC1, with its EVSE cs001-1.
        /// </summary>
        private async Task AtLOC1()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                                    new JProperty("connectorId",  1),
                                    new JProperty("errorCode",    "NoError"),
                                    new JProperty("status",       "Available"),
                                    new JProperty("timestamp",    DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
                                )));

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1") is not null,
                                            "The EVSE of the station was not made.");

        }

        #endregion


        #region AnIdTagThatNamesTheTicketInFullIsAUseOfIt()

        /// <summary>
        /// An idTag of the EMSP and the full id of the ticket - longer than
        /// OCPP 1.6 allows, on purpose -: accepted, though no partner knows it,
        /// and only for the moment; kept as a use of the ticket with its EMSP,
        /// though no use of OCPP 2.1 named either; and a charge detail record
        /// of the ticket.
        /// </summary>
        [Test]
        public async Task AnIdTagThatNamesTheTicketInFullIsAUseOfIt()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();

            var asked          = await Authorize16(ChargingTickets.IdTag16);
            var started        = await Started16  (ChargingTickets.IdTag16);
            var transactionId  = started.Value<Int64>("transactionId").ToString();

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", transactionId) is not null,
                                            "The transaction was not kept as one of the ticket.");

            var use16 = CSMS.TicketUseOf("cs001", transactionId)!;

            Assert.Multiple(() => {

                Assert.That(StatusOf(asked),    Is.EqualTo("Accepted"), asked.  ToString());
                Assert.That(StatusOf(started),  Is.EqualTo("Accepted"), started.ToString());
                Assert.That(ExpiryOf(asked),    Is.LessThan(DateTimeOffset.UtcNow.AddMinutes(1)), "The station may keep the ticket in its cache.");
                Assert.That(ExpiryOf(started),  Is.LessThan(DateTimeOffset.UtcNow.AddMinutes(1)), "The station may keep the ticket in its cache.");

                Assert.That(use16.Protocol,     Is.EqualTo("ocpp1.6"));
                Assert.That(use16.IdToken,      Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(use16.HasFullId,    Is.True);
                Assert.That(use16.EMSP,         Is.EqualTo(ChargingTickets.EMSP));

                Assert.That(CSMS.TicketsUsedTwice,  Is.Empty);

            });

            await StopTransaction16(transactionId, 9_000);

            await StationsAtLocations.Until(() => use16.CDRState == TicketCDRStates.Sent,
                                            $"The charge detail record was not taken by the EMSP: {use16.CDRState} {use16.CDRProblem}");

            JObject cdr;

            lock (emsp.CDRs)
                cdr = emsp.CDRs.Single();

            Assert.Multiple(() => {
                Assert.That(cdr["cdr_token"]?.Value<String>("uid"),          Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(cdr["cdr_token"]?.Value<String>("contract_id"),  Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(cdr.Value<Decimal>("total_energy"),              Is.EqualTo(7m));
            });

        }

        #endregion

        #region TheEvidenceOfAStartOfOCPP16IsKept()

        /// <summary>
        /// A station of OCPP 1.6 carries the evidence - the ticket, the start
        /// request, the limits - in the customData of its StartTransaction, as
        /// one of OCPP 2.1 does in its TransactionEvent (section 10.11): it is
        /// kept with the use, and goes to the EMSP with a report of the ticket
        /// started on twice.
        /// </summary>
        [Test]
        public async Task TheEvidenceOfAStartOfOCPP16IsKept()
        {

            await AtLOC1();

            var started        = await Started16(ChargingTickets.IdTag16, ChargingTickets.Evidence());
            var transactionId  = started.Value<Int64>("transactionId").ToString();

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", transactionId) is not null,
                                            "The transaction was not kept as one of the ticket.");

            var evidence = CSMS.TicketUseOf("cs001", transactionId)!.Evidence;

            Assert.Multiple(() => {
                Assert.That(evidence,                                    Is.Not.Null, "The evidence of the start was not kept.");
                Assert.That(evidence?["ticket"]?.      Value<String>(),  Is.EqualTo(ChargingTickets.Evidence()["ticket"]?.      Value<String>()));
                Assert.That(evidence?["startRequest"]?.Value<String>(),  Is.EqualTo(ChargingTickets.Evidence()["startRequest"]?.Value<String>()));
            });

        }

        #endregion

        #region AnAuthorizeOfATicketStartedOnAlreadyIsBlocked()

        /// <summary>
        /// The ticket was started on at cs002 in OCPP 2.1: cs001, asking before
        /// it starts, is told "Blocked" - and where it started on it anyway,
        /// offline, the start is accepted, the ticket is one started on twice,
        /// and its EMSP is told.
        /// </summary>
        [Test]
        public async Task AnAuthorizeOfATicketStartedOnAlreadyIsBlocked()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);

            await using var cs002 = await AnotherStation.Connect(CSMS, "cs002");

            await cs002.Send(ChargingTickets.TransactionEvent("Started", "T7", 0, 50_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs002", "T7") is not null,
                                            "The transaction of the ticket at cs002 was not kept.");

            var asked    = await Authorize16(ChargingTickets.IdTag16);
            var started  = await Started16  (ChargingTickets.IdTag16);

            await StationsAtLocations.Until(() => { lock (emsp.DoubleUses) return emsp.DoubleUses.Count == 1; },
                                            "The EMSP was not told of the ticket started on twice.");

            var report = emsp.DoubleUses[0].Report;

            Assert.Multiple(() => {

                Assert.That(StatusOf(asked),    Is.EqualTo("Blocked"),  asked.  ToString());
                Assert.That(ExpiryOf(asked),    Is.LessThan(DateTimeOffset.UtcNow.AddMinutes(1)), "The station may keep the ticket in its cache.");
                Assert.That(StatusOf(started),  Is.EqualTo("Accepted"), started.ToString());

                Assert.That(CSMS.Log.Recent(500).Select(entry => entry.Message),
                            Has.Some.EqualTo("The charging ticket 3f2a91c0... of DE*GDF at 'cs001' was turned away: it was started on already, in cs002/T7."));

                Assert.That(CSMS.TicketsUsedTwice.Single().TicketId,  Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(report.Value<String>("ticketId"),         Is.EqualTo(ChargingTickets.TicketId));
                Assert.That(report.Value<String>("emsp"),             Is.EqualTo(ChargingTickets.EMSP));
                Assert.That(report["uses"]?.Select(use => use.Value<String>("stationId")),
                                                                      Is.EqualTo(new[] { "cs002", "cs001" }));
                Assert.That(report["uses"]?[1]?["idTagShort"],        Is.Null, "The idTag named the full id.");

            });

        }

        #endregion

        #region TheTicketIsShownAgainToStopItsTransaction()

        /// <summary>
        /// The ticket shown again at the station whose transaction it started,
        /// while it runs, is accepted - to stop it -, and once it ended, is
        /// turned away.
        /// </summary>
        [Test]
        public async Task TheTicketIsShownAgainToStopItsTransaction()
        {

            var started        = await Started16(ChargingTickets.IdTag16);
            var transactionId  = started.Value<Int64>("transactionId").ToString();

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", transactionId) is not null,
                                            "The transaction was not kept as one of the ticket.");

            var whileItRuns    = await Authorize16(ChargingTickets.IdTag16);

            await StopTransaction16(transactionId, 3_000);

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", transactionId)?.Ended is not null,
                                            "The transaction did not end.");

            var afterwards     = await Authorize16(ChargingTickets.IdTag16);

            Assert.Multiple(() => {
                Assert.That(StatusOf(started),      Is.EqualTo("Accepted"), started.    ToString());
                Assert.That(StatusOf(whileItRuns),  Is.EqualTo("Accepted"), whileItRuns.ToString());
                Assert.That(StatusOf(afterwards),   Is.EqualTo("Blocked"),  afterwards. ToString());
            });

        }

        #endregion

        #region AnIdTagThatDoesNotNameATicketInFullIsACard(IdTag)

        /// <summary>
        /// An idTag almost like one that names a ticket in full is a card, and
        /// no partner's: turned away, and no use of a ticket.
        /// </summary>
        [TestCase("DE*GDF*3f2a91c04b7d4e18a6c2d0f9b1e87a5",    Description = "31 characters")]
        [TestCase("DE*GDF*3f2a91c04b7d4e18a6c2d0f9b1e87a55a",  Description = "33 characters")]
        [TestCase("DE*GDF*3f2a91c04b7d4e18a6c2d0f9b1e87a5g",   Description = "not hexadecimal")]
        [TestCase("DEU*GDF*3f2a91c04b7d4e18a6c2d0f9b1e87a55",  Description = "a country of three letters")]
        [TestCase("DE-GDF-3f2a91c04b7d4e18a6c2d0f9b1e87a55",   Description = "not the stars")]
        [TestCase("3f2a91c04b7d4e18a6c2d0f9b1e87a55",          Description = "no EMSP")]
        public async Task AnIdTagThatDoesNotNameATicketInFullIsACard(String IdTag)
        {

            var asked    = await Authorize16(IdTag);
            var started  = await Started16  (IdTag);

            // Nothing to wait for: what is not kept never shows.
            await Task.Delay(1000);

            Assert.Multiple(() => {
                Assert.That(StatusOf(asked),    Is.EqualTo("Invalid"), asked.  ToString());
                Assert.That(StatusOf(started),  Is.EqualTo("Invalid"), started.ToString());
                Assert.That(CSMS.TicketUses,    Is.Empty);
            });

        }

        #endregion

        #region APartnersCardThatLooksLikeATicketIsACard()

        /// <summary>
        /// A token a roaming partner pushed, that looks like an idTag naming a
        /// ticket in full, is the partner's card: accepted as such, for as long
        /// as a card is, and no use of a ticket.
        /// </summary>
        [Test]
        public async Task APartnersCardThatLooksLikeATicketIsACard()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);

            using var partner = new HttpClient { BaseAddress = new Uri(BaseURL) };

            partner.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                              "Token",
                                                              Convert.ToBase64String(Encoding.UTF8.GetBytes(StubEMSP.TokenOfTheCSMS))
                                                          );

            partner.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            var put   = await partner.PutAsync(
                                  $"/ext/v2.3.0/cpo/tokens/DE/GDF/{Uri.EscapeDataString(ChargingTickets.IdTag16)}",
                                  new StringContent(new JObject(
                                      new JProperty("country_code",  "DE"),
                                      new JProperty("party_id",      "GDF"),
                                      new JProperty("uid",           ChargingTickets.IdTag16),
                                      new JProperty("type",          "RFID"),
                                      new JProperty("contract_id",   "DE-GDF-C12345678-X"),
                                      new JProperty("issuer",        "Stub EMSP"),
                                      new JProperty("valid",         true),
                                      new JProperty("whitelist",     "ALLOWED"),
                                      new JProperty("last_updated",  "2026-11-01T10:00:00Z")
                                  ).ToString(), Encoding.UTF8, "application/json")
                              );

            Assert.That(put.IsSuccessStatusCode, Is.True, $"PUT of the card answered {(Int32) put.StatusCode}: {await put.Content.ReadAsStringAsync()}");

            var started  = await Started16(ChargingTickets.IdTag16);

            // Nothing to wait for: what is not kept never shows.
            await Task.Delay(1000);

            Assert.Multiple(() => {
                Assert.That(StatusOf(started),  Is.EqualTo("Accepted"), started.ToString());
                Assert.That(ExpiryOf(started),  Is.GreaterThan(DateTimeOffset.UtcNow.AddMinutes(5)), "A card is kept in the station's cache.");
                Assert.That(CSMS.TicketUses,    Is.Empty);
            });

        }

        #endregion

    }

}
