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

using org.GraphDefined.Vanaheimr.Illias;
using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.OCPPv2_1;
using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// A charging station's Authorize, answered with what the roaming partners
    /// said of the card.
    /// </summary>
    /// <remarks>
    /// The OCPP node answered every Authorize by itself: "Invalid" of every
    /// card a partner had sent, as nothing filled its list, and "Accepted" of
    /// three cards it knows for testing, which are nobody's. A plain HTTP
    /// client stands in for the partner and pushes the cards over OCPI 2.2.1,
    /// and a plain WebSocket client for the station that asks.
    /// </remarks>
    [TestFixture]
    public class AuthorizationTests : ACSMSTests
    {

        #region Data

        private const String  ThePassword  = "a-password-long-enough-for-ocpp";

        private const String  AValidCard   = "04A2B3C4D5E6F7";
        private const String  NotValid     = "04BBBBBBBBBBBB";
        private const String  AskedOfItsPartner = "04DDDDDDDDDDDD";
        private const String  AskedWherePossible = "04EEEEEEEEEEEE";
        private const String  NobodysCard  = "04CCCCCCCCCCCC";

        #endregion

        #region Data of the partner

        /// <summary>
        /// The token the partner calls this CSMS with.
        /// </summary>
        private String  ourToken   = "";

        #endregion

        #region (override) Configuration

        protected override JObject Configuration
        {
            get
            {

                var configuration = TestCSMSs.LoopbackPartners(TestCSMSs.Offline);

                configuration.Add(new JProperty("webSocketServer", new JObject(
                    new JProperty("enabled",           true),
                    new JProperty("address",           "127.0.0.1"),
                    new JProperty("port",              TestPorts.Free().ToUInt16()),
                    new JProperty("clientAuthentication",  new JArray("httpAuthWithoutTLS")),
                    new JProperty("subprotocols",      new JArray("ocpp2.1", "ocpp1.6"))
                )));

                return configuration;

            }
        }

        #endregion

        #region SetUp

        [SetUp]
        public async Task APartnerPushesItsCards()
        {

            var added = await CSMS.AddRemotePartyAsync(new JObject(
                                       new JProperty("version",      "2.2.1"),
                                       new JProperty("countryCode",  "DE"),
                                       new JProperty("partyId",      "GDF"),
                                       new JProperty("role",         "EMSP"),
                                       new JProperty("name",         "Test EMSP")
                                   ));

            Assert.That(added.Success, Is.True, added.Message);

            ourToken = added.Data!.Value<String>("ourToken")!;

            foreach (var (uid, valid, whitelist) in new[] {
                                                       (AValidCard,         true,   "ALLOWED"),
                                                       (NotValid,           false,  "ALLOWED"),
                                                       (AskedOfItsPartner,  true,   "NEVER"),
                                                       (AskedWherePossible, true,   "ALLOWED_OFFLINE")
                                                   })
                await PushTheCard(uid, valid, whitelist);

        }

        #endregion

        #region (private) PushTheCard(uid, valid, whitelist)

        /// <summary>
        /// The partner pushes a card over OCPI 2.2.1 - or pushes it again,
        /// with something else to say of it.
        /// </summary>
        private async Task PushTheCard(String   uid,
                                       Boolean  valid,
                                       String   whitelist)
        {

            using var partner = new HttpClient { BaseAddress = new Uri(BaseURL) };

            partner.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                              "Token",
                                                              Convert.ToBase64String(Encoding.UTF8.GetBytes(ourToken))
                                                          );

            partner.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            var put  = await partner.PutAsync(
                                 $"/ext/v2.2.1/cpo/tokens/DE/GDF/{uid}",
                                 new StringContent(new JObject(
                                     new JProperty("country_code",  "DE"),
                                     new JProperty("party_id",      "GDF"),
                                     new JProperty("uid",           uid),
                                     new JProperty("type",          "RFID"),
                                     new JProperty("contract_id",   "DE-GDF-C12345678-X"),
                                     new JProperty("issuer",        "Test EMSP"),
                                     new JProperty("valid",         valid),
                                     new JProperty("whitelist",     whitelist),
                                     new JProperty("last_updated",  DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
                                 ).ToString(), Encoding.UTF8, "application/json")
                             );

            var text = await put.Content.ReadAsStringAsync();

            Assert.That(put.IsSuccessStatusCode, Is.True, $"PUT of the card {uid} answered {(Int32) put.StatusCode}: {text}");

        }

        #endregion

        #region (private) AStationAsksAbout(UID)

        /// <summary>
        /// A station signed in with a password asks about a card, and what it
        /// is answered: the idTokenInfo of the CALLRESULT.
        /// </summary>
        private async Task<JObject> AStationAsksAbout(String UID)

            => (JObject) (await AStationSends("ocpp2.1", "Authorize", new JObject(
                              new JProperty("idToken", new JObject(
                                  new JProperty("idToken",  UID),
                                  new JProperty("type",     "ISO14443")
                              ))
                          )))["idTokenInfo"]!;

        #endregion

        #region (private) AStationSends(Subprotocol, Action, Payload)

        /// <summary>
        /// A station signed in with a password sends a request in the given
        /// subprotocol, and what it is answered: the payload of the
        /// CALLRESULT.
        /// </summary>
        private async Task<JObject> AStationSends(String   Subprotocol,
                                                  String   Action,
                                                  JObject  Payload)
        {

            Assert.That(CSMS.WebSocketLogins.TrySetPasswordAuthentication(User_Id.Parse("cs001"), ThePassword, null, null, out var error), Is.True, error);

            using var station = new ClientWebSocket();

            station.Options.AddSubProtocol(Subprotocol);
            station.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"cs001:{ThePassword}")));

            await station.ConnectAsync(new Uri($"ws://127.0.0.1:{CSMS.OCPPServerSettings.TCPPort}"), CancellationToken.None);

            Assert.That(station.SubProtocol, Is.EqualTo(Subprotocol));

            var request = new JArray(2, "asked-1", Action, Payload);

            await station.SendAsync(Encoding.UTF8.GetBytes(request.ToString(Newtonsoft.Json.Formatting.None)), WebSocketMessageType.Text, true, CancellationToken.None);

            using var patience  = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var buffer          = new Byte[1 << 16];

            while (true)
            {

                var text = new StringBuilder();
                WebSocketReceiveResult result;

                do
                {
                    result = await station.ReceiveAsync(buffer, patience.Token);
                    text.Append(Encoding.UTF8.GetString(buffer, 0, result.Count));
                }
                while (!result.EndOfMessage);

                var frame = JArray.Parse(text.ToString());

                // Whatever the CSMS asks by itself in between is not the answer.
                if (frame[1]?.Value<String>() != "asked-1")
                    continue;

                Assert.That(frame[0]!.Value<Int32>(), Is.EqualTo(3), $"The {Action} was answered with an error: {frame}");

                station.Abort();

                return (JObject) frame[2]!;

            }

        }

        #endregion


        #region ACardIsWhatItsPartnerSaysItIs()

        /// <summary>
        /// A card charges where a partner sent it, calls it valid and lets this
        /// operator decide on it - and is turned away with the reason
        /// otherwise.
        /// </summary>
        [Test]
        public async Task ACardIsWhatItsPartnerSaysItIs()
        {

            var valid    = await CSMS.AuthorizationOf(AValidCard);
            var lower    = await CSMS.AuthorizationOf(AValidCard.ToLowerInvariant());
            var notValid = await CSMS.AuthorizationOf(NotValid);
            var never    = await CSMS.AuthorizationOf(AskedOfItsPartner);
            var nobodys  = await CSMS.AuthorizationOf(NobodysCard);

            Assert.Multiple(() => {

                Assert.That(valid.   Status,   Is.EqualTo(AuthorizationStatus.Accepted));
                Assert.That(valid.   Partner,  Is.EqualTo("DE*GDF"));
                Assert.That(lower.   Status,   Is.EqualTo(AuthorizationStatus.Accepted), "a UID is the same card in lower case");

                Assert.That(notValid.Status,   Is.EqualTo(AuthorizationStatus.Invalid));
                Assert.That(notValid.Partner,  Is.EqualTo("DE*GDF"));

                // Its partner's to decide on when it is used, and the partner
                // - a client that pushed, and handed out no versions URL - is
                // nowhere to be asked: not accepted on what was pushed.
                Assert.That(never.   Status,   Is.EqualTo(AuthorizationStatus.Unknown));
                Assert.That(never.   Why,      Does.Contain("NEVER").And.Contain("could not be asked"));

                Assert.That(nobodys. Status,   Is.EqualTo(AuthorizationStatus.Unknown));
                Assert.That(nobodys. Partner,  Is.Null);

            });

        }

        #endregion

        #region TheCardsTheNodeKnowsForTestingAreNobodys(UID)

        /// <summary>
        /// The three cards the OCPP node accepts for testing are no partner's,
        /// and charge nowhere at this CSMS.
        /// </summary>
        [TestCase("3bac1b20")]
        [TestCase("04E77E7318DE")]
        [TestCase("aabbccdd")]
        public async Task TheCardsTheNodeKnowsForTestingAreNobodys(String UID)
        {

            var answered = await AStationAsksAbout(UID);

            Assert.That(answered.Value<String>("status"), Is.EqualTo("Unknown"), answered.ToString());

        }

        #endregion

        #region AStationIsToldWhatThePartnerSaid()

        /// <summary>
        /// Over the wire: a station's Authorize is answered "Accepted" for the
        /// card a partner calls valid, with how long the station may go by
        /// that, and with the reason for the others.
        /// </summary>
        [Test]
        public async Task AStationIsToldWhatThePartnerSaid()
        {

            var valid     = await AStationAsksAbout(AValidCard);
            var notValid  = await AStationAsksAbout(NotValid);
            var nobodys   = await AStationAsksAbout(NobodysCard);

            Assert.Multiple(() => {

                Assert.That(valid.   Value<String>("status"),  Is.EqualTo("Accepted"), valid.ToString());
                Assert.That(notValid.Value<String>("status"),  Is.EqualTo("Invalid"),  notValid.ToString());
                Assert.That(nobodys. Value<String>("status"),  Is.EqualTo("Unknown"),  nobodys.ToString());

                Assert.That(valid["cacheExpiryDateTime"],      Is.Not.Null, "The station is not told how long the answer holds.");

            });

            // What the log says of the three questions: who the card is of,
            // why it was turned away - and its last four characters only.
            var said = CSMS.Log.Recent(200).
                            Select(entry => entry.Message).
                            Where (message => message.StartsWith("The card ", StringComparison.Ordinal)).
                            ToArray();

            Assert.Multiple(() => {
                Assert.That(said.Length,  Is.EqualTo(3));
                Assert.That(said,         Has.Some.Contains("was accepted").And.Contains("DE*GDF"));
                Assert.That(said,         Has.Some.Contains("was turned away (Invalid)"));
                Assert.That(said,         Has.Some.Contains("was turned away (Unknown)"));
                Assert.That(said,         Has.None.Contains(AValidCard), "The authorization log says a card's whole UID.");
            });

        }

        #endregion

        #region AStationOfOCPP16IsToldWhatThePartnerSaid()

        /// <summary>
        /// A station of OCPP 1.6 is told of its cards what one of OCPP 2.1 is,
        /// in the fewer words of OCPP 1.6: a card nobody sent is not valid,
        /// as OCPP 1.6 has no "Unknown".
        /// </summary>
        [Test]
        public async Task AStationOfOCPP16IsToldWhatThePartnerSaid()
        {

            var valid     = (JObject) (await AStationSends("ocpp1.6", "Authorize", new JObject(new JProperty("idTag", AValidCard))))  ["idTagInfo"]!;
            var notValid  = (JObject) (await AStationSends("ocpp1.6", "Authorize", new JObject(new JProperty("idTag", NotValid))))    ["idTagInfo"]!;
            var nobodys   = (JObject) (await AStationSends("ocpp1.6", "Authorize", new JObject(new JProperty("idTag", NobodysCard))))  ["idTagInfo"]!;
            var forTests  = (JObject) (await AStationSends("ocpp1.6", "Authorize", new JObject(new JProperty("idTag", "aabbccdd"))))  ["idTagInfo"]!;

            Assert.Multiple(() => {

                Assert.That(valid.   Value<String>("status"),  Is.EqualTo("Accepted"), valid.ToString());
                Assert.That(notValid.Value<String>("status"),  Is.EqualTo("Invalid"),  notValid.ToString());
                Assert.That(nobodys. Value<String>("status"),  Is.EqualTo("Invalid"),  nobodys.ToString());
                Assert.That(forTests.Value<String>("status"),  Is.EqualTo("Invalid"),  forTests.ToString());

                Assert.That(valid["expiryDate"],               Is.Not.Null, "The station is not told how long the answer holds.");

            });

            var said = CSMS.Log.Recent(200).
                            Select(entry => entry.Message).
                            Where (message => message.StartsWith("The card ", StringComparison.Ordinal)).
                            ToArray();

            Assert.Multiple(() => {
                Assert.That(said.Length,  Is.EqualTo(4));
                Assert.That(said,         Has.Some.Contains("was accepted").And.Contains("DE*GDF"));
                Assert.That(said,         Has.Some.Contains("was turned away (Invalid)"));
                Assert.That(said,         Has.None.Contains(AValidCard), "The authorization log says a card's whole UID.");
            });

        }

        #endregion

        #region AStationOfOCPP16StartsATransactionWithTheCard()

        /// <summary>
        /// A station of OCPP 1.6 may start a transaction without asking first:
        /// the transaction gets its number whatever the card is, and the
        /// station is told of the card what an Authorize would have told it -
        /// not "Accepted" of every card, as the stand-in of the node said.
        /// </summary>
        [Test]
        public async Task AStationOfOCPP16StartsATransactionWithTheCard()
        {

            static JObject Start(String UID)
                => new (new JProperty("connectorId",  1),
                        new JProperty("idTag",        UID),
                        new JProperty("meterStart",   0),
                        new JProperty("timestamp",    "2026-12-03T10:00:00Z"));

            var valid    = await AStationSends("ocpp1.6", "StartTransaction", Start(AValidCard));
            var nobodys  = await AStationSends("ocpp1.6", "StartTransaction", Start(NobodysCard));

            Assert.Multiple(() => {

                Assert.That(valid  ["idTagInfo"]!.Value<String>("status"),  Is.EqualTo("Accepted"), valid.ToString());
                Assert.That(nobodys["idTagInfo"]!.Value<String>("status"),  Is.EqualTo("Invalid"),  nobodys.ToString());

                Assert.That(valid  ["transactionId"],  Is.Not.Null, valid.  ToString());
                Assert.That(nobodys["transactionId"],  Is.Not.Null, nobodys.ToString());

            });

            Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                        Has.Some.Contains("was accepted for a transaction").And.Contains("DE*GDF"));

        }

        #endregion

        #region (private static) ATransactionEvent(EventType, TriggerReason, UID = null, Type = "ISO14443")

        /// <summary>
        /// A TransactionEvent of OCPP 2.1, with the card it names - or none.
        /// </summary>
        private static JObject ATransactionEvent(String   EventType,
                                                 String   TriggerReason,
                                                 String?  UID    = null,
                                                 String   Type   = "ISO14443")
        {

            var transactionInfo = new JObject(new JProperty("transactionId", "T1"));

            if (EventType == "Ended")
                transactionInfo.Add("stoppedReason", "Local");

            var payload = new JObject(
                              new JProperty("eventType",        EventType),
                              new JProperty("timestamp",        "2026-12-27T10:00:00.000Z"),
                              new JProperty("triggerReason",    TriggerReason),
                              new JProperty("seqNo",            0),
                              new JProperty("transactionInfo",  transactionInfo),
                              new JProperty("evse",             new JObject(new JProperty("id", 1), new JProperty("connectorId", 1)))
                          );

            if (UID is not null)
                payload.Add("idToken", new JObject(
                                           new JProperty("idToken",  UID),
                                           new JProperty("type",     Type)
                                       ));

            return payload;

        }

        #endregion

        #region AStationOfOCPP21StartsATransactionWithTheCard(EventType, TriggerReason)

        /// <summary>
        /// A station of OCPP 2.1 may start a transaction without asking first
        /// - by its cache, by its local list, offline, or because it was told
        /// to: it is told of the card what an Authorize would have told it,
        /// not "Accepted" of every card, as the stand-in of the node said.
        /// </summary>
        [TestCase("Started",  "Authorized")]
        [TestCase("Started",  "RemoteStart")]
        [TestCase("Started",  "CablePluggedIn")]
        [TestCase("Updated",  "Authorized")]
        public async Task AStationOfOCPP21StartsATransactionWithTheCard(String  EventType,
                                                                        String  TriggerReason)
        {

            var valid     = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent(EventType, TriggerReason, AValidCard)))       ["idTokenInfo"] as JObject;
            var notValid  = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent(EventType, TriggerReason, NotValid)))         ["idTokenInfo"] as JObject;
            var never     = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent(EventType, TriggerReason, AskedOfItsPartner)))["idTokenInfo"] as JObject;
            var nobodys   = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent(EventType, TriggerReason, NobodysCard)))      ["idTokenInfo"] as JObject;

            Assert.Multiple(() => {

                Assert.That(valid?.   Value<String>("status"),  Is.EqualTo("Accepted"), valid?.   ToString());
                Assert.That(notValid?.Value<String>("status"),  Is.EqualTo("Invalid"),  notValid?.ToString());
                Assert.That(never?.   Value<String>("status"),  Is.EqualTo("Unknown"),  never?.   ToString());
                Assert.That(nobodys?. Value<String>("status"),  Is.EqualTo("Unknown"),  nobodys?. ToString());

                Assert.That(valid?.Value<DateTime>("cacheExpiryDateTime").ToUniversalTime(),
                            Is.LessThan(DateTime.UtcNow + CSMS.AuthorizationCacheTime + TimeSpan.FromMinutes(1)),
                            "The station may go by the answer for longer than by that to its Authorize.");

            });

            Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                        Has.Some.Contains("was accepted for a transaction").And.Contains("DE*GDF"));

            Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                        Has.Some.Contains("was turned away for a transaction (Unknown)"));

        }

        #endregion

        #region ATransactionEventWithoutACardIsToldOfNone()

        /// <summary>
        /// An event that names no card is told of none - also where a card is
        /// what triggered it.
        /// </summary>
        [Test]
        public async Task ATransactionEventWithoutACardIsToldOfNone()
        {

            var authorized  = await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent("Updated", "Authorized"));
            var metered     = await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent("Updated", "MeterValuePeriodic"));

            Assert.Multiple(() => {
                Assert.That(authorized["idTokenInfo"],  Is.Null, authorized.ToString());
                Assert.That(metered   ["idTokenInfo"],  Is.Null, metered.   ToString());
            });

        }

        #endregion

        #region WhatNoPartnerIsAskedOfIsAccepted(UID, Type)

        /// <summary>
        /// A station that lets everybody charge at a button, and one that
        /// started on a charging ticket it checked itself, are told so - and
        /// not to remember it.
        /// </summary>
        [TestCase("",                                  "NoAuthorization")]
        [TestCase("0123456789abcdef0123456789abcdef",  "ChargingTicket")]
        public async Task WhatNoPartnerIsAskedOfIsAccepted(String  UID,
                                                           String  Type)
        {

            var answered = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent("Started", "Authorized", UID, Type)))["idTokenInfo"] as JObject;

            Assert.Multiple(() => {

                Assert.That(answered?.Value<String>("status"),  Is.EqualTo("Accepted"), answered?.ToString());

                Assert.That(answered?.Value<DateTime>("cacheExpiryDateTime").ToUniversalTime(),
                            Is.LessThan(DateTime.UtcNow + TimeSpan.FromMinutes(1)));

            });

        }

        #endregion

        #region ThePartnerIsAskedOncePerCharge()

        /// <summary>
        /// A partner that wants to be asked when its card is used is asked
        /// once: not again for the transaction the station starts on the
        /// answer to its Authorize, nor when the card ends it.
        /// </summary>
        /// <remarks>
        /// The partner is nowhere to be asked, and the log says of every time
        /// it was tried.
        /// </remarks>
        [Test]
        public async Task ThePartnerIsAskedOncePerCharge()
        {

            Int32 Asked()
                => CSMS.Log.Recent(200).Count(entry => entry.Message.Contains("could not be asked of DE*GDF"));

            var before   = Asked();
            var asked    = await AStationAsksAbout(AskedWherePossible);
            var after    = Asked();
            var started  = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent("Started", "Authorized",     AskedWherePossible)))["idTokenInfo"] as JObject;
            var ended    = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent("Ended",   "StopAuthorized", AskedWherePossible)))["idTokenInfo"] as JObject;

            Assert.Multiple(() => {

                Assert.That(asked.   Value<String>("status"),  Is.EqualTo("Accepted"), asked.   ToString());
                Assert.That(started?.Value<String>("status"),  Is.EqualTo("Accepted"), started?.ToString());
                Assert.That(ended?.  Value<String>("status"),  Is.EqualTo("Accepted"), ended?.  ToString());

                Assert.That(after - before,                    Is.EqualTo(1), "The Authorize did not ask the partner.");
                Assert.That(Asked(),                           Is.EqualTo(after), "The partner was asked again.");

            });

        }

        #endregion

        #region ACardAcceptedBeforeIsTurnedAwayOnceItsPartnerSaysSo()

        /// <summary>
        /// What was said of a card a moment ago spares its partner a question,
        /// and no more: once the partner says it is not valid, the next
        /// transaction with it is told so.
        /// </summary>
        [Test]
        public async Task ACardAcceptedBeforeIsTurnedAwayOnceItsPartnerSaysSo()
        {

            var asked = await AStationAsksAbout(AskedWherePossible);

            await PushTheCard(AskedWherePossible, false, "ALLOWED_OFFLINE");

            var started = (await AStationSends("ocpp2.1", "TransactionEvent", ATransactionEvent("Started", "Authorized", AskedWherePossible)))["idTokenInfo"] as JObject;

            Assert.Multiple(() => {
                Assert.That(asked.   Value<String>("status"),  Is.EqualTo("Accepted"), asked.   ToString());
                Assert.That(started?.Value<String>("status"),  Is.EqualTo("Invalid"),  started?.ToString());
            });

        }

        #endregion

    }

}
