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

using System.Net.Http.Headers;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using cloud.charging.open.CSMS.ChargingTickets;
using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.RoamingCharges;
using cloud.charging.open.CSMS.WebPayments;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    #region Cards

    /// <summary>
    /// What the fixtures below send and look for: a card of the stub EMSP,
    /// pushed over OCPI, and the frames of a station it was shown at.
    /// </summary>
    internal static class Cards
    {

        /// <summary>
        /// The uid of a card.
        /// </summary>
        public const String UID = "04A2B3C4D5E6F7";

        /// <summary>
        /// The id token of OCPP 2.1 of a card.
        /// </summary>
        public static JObject Token(String UID = UID)

            => new (
                   new JProperty("idToken",  UID),
                   new JProperty("type",     "ISO14443")
               );

        /// <summary>
        /// The stub EMSP pushes a card over OCPI - or pushes it again, with
        /// something else to say of it.
        /// </summary>
        public static async Task Push(String   BaseURL,
                                      String   UID        = UID,
                                      String   Whitelist  = "ALLOWED",
                                      Boolean  Valid      = true,
                                      String   Version    = "2.3.0",
                                      String   Token      = StubEMSP.TokenOfTheCSMS)
        {

            using var partner = new HttpClient { BaseAddress = new Uri(BaseURL) };

            partner.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Token", Convert.ToBase64String(Encoding.UTF8.GetBytes(Token)));
            partner.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            var put = await partner.PutAsync(
                                $"/ext/v{Version}/cpo/tokens/DE/GDF/{UID}",
                                new StringContent(StubEMSP.Card(UID, Whitelist, Valid).ToString(), Encoding.UTF8, "application/json")
                            );

            Assert.That(put.IsSuccessStatusCode, Is.True, $"PUT of the card answered {(Int32) put.StatusCode}: {await put.Content.ReadAsStringAsync()}");

        }

        /// <summary>
        /// The sessions the EMSP was told, as they came.
        /// </summary>
        public static JObject[] SessionsOf(StubEMSP EMSP)
        {
            lock (EMSP.Sessions)
                return [.. EMSP.Sessions];
        }

        /// <summary>
        /// The charge detail records the EMSP took.
        /// </summary>
        public static JObject[] CDRsOf(StubEMSP EMSP)
        {
            lock (EMSP.CDRs)
                return [.. EMSP.CDRs];
        }

    }

    #endregion


    /// <summary>
    /// The transactions a station of OCPP 2.1 started with a card of a roaming
    /// partner: a session of OCPI 2.3.0 while they run, and a charge detail
    /// record for the partner once they ended.
    /// </summary>
    [TestFixture]
    public class CardChargeTests : AConnectedStationTests
    {

        #region Data

        private TestClock clock = new (DateTimeOffset.UtcNow);

        #endregion

        #region (override) Configuration / Clock

        protected override JObject Configuration
            => ChargingTickets.Configuration(base.Configuration);

        /// <summary>
        /// A clock that is moved by hand: how often a session is told is a
        /// matter of minutes.
        /// </summary>
        protected override TimeProvider Clock
            => clock;

        /// <summary>
        /// The next test reads the time as it is: NUnit keeps one instance of a
        /// fixture for all of its tests.
        /// </summary>
        [OneTimeSetUp, TearDown]
        public void AClockThatStandsNow()
            => clock = new TestClock(DateTimeOffset.UtcNow);

        #endregion

        #region (private) AtLOC1() / Event(...) / ChargeOf(TransactionId) / Sent(TransactionId)

        /// <summary>
        /// The station cs001 at the location LOC1, with its EVSE made.
        /// </summary>
        private async Task AtLOC1()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await SendToTheCSMS(ChargingTickets.StatusNotification(1));

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1") is not null,
                                            "The EVSE of the station was not made.");

        }

        /// <summary>
        /// A TransactionEvent the CSMS answered: with the card in the first.
        /// </summary>
        private async Task<JObject> Event(String           EventType,
                                          Int32            SequenceNumber,
                                          Decimal          MeterWh,
                                          DateTimeOffset?  Timestamp      = null,
                                          String           TransactionId  = "T1",
                                          String           UID            = Cards.UID,
                                          Action<JObject>? But            = null)
        {

            var frame = ChargingTickets.TransactionEvent(EventType, TransactionId, SequenceNumber, MeterWh, IdToken: Cards.Token(UID));

            if (Timestamp is DateTimeOffset at)
                ChargingTicketTests.At(frame, at);

            var payload = (JObject) frame[3]!;

            payload.Remove("customData");
            payload.Remove("offline");

            But?.Invoke(payload);

            var answer = await AskTheCSMS(frame);

            Assert.That(answer[0]!.Value<Int32>(), Is.EqualTo(3), answer.ToString());

            return (JObject) answer[2]!;

        }

        private CardCharge? ChargeOf(String TransactionId = "T1")
            => CSMS.CardChargeOf("cs001", TransactionId);

        private Task Sent(String TransactionId = "T1")

            => StationsAtLocations.Until(() => ChargeOf(TransactionId)?.CDRState == TicketCDRStates.Sent,
                                         $"The charge detail record was not taken by the EMSP: {ChargeOf(TransactionId)?.CDRState} {ChargeOf(TransactionId)?.CDRProblem}");

        #endregion


        #region ACardChargeIsASessionAndThenACDR()

        /// <summary>
        /// A transaction started with a card its partner allows without being
        /// asked: a session, ACTIVE at its start and COMPLETED at its end, and
        /// the charge detail record that names it, with the energy and what it
        /// costs by the tariff of the connector - 10 kWh at 49 cents.
        /// </summary>
        [Test]
        public async Task ACardChargeIsASessionAndThenACDR()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await ChargingTicketTests.TariffsAtLOC1(CSMS);
            await Cards.Push(BaseURL);

            var start  = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 7200);
            var told   = await Event("Started", 0, 1_000, start);

            Assert.That(told["idTokenInfo"]?.Value<String>("status"), Is.EqualTo("Accepted"), told.ToString());

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).Length > 0,
                                            $"The EMSP was not told of the session: {ChargeOf()?.SessionProblem}");

            var active = Cards.SessionsOf(emsp).First();

            Assert.Multiple(() => {
                Assert.That(active.Value<String>("status"),                      Is.EqualTo("ACTIVE"));
                Assert.That(active.Value<String>("auth_method"),                 Is.EqualTo("WHITELIST"));
                Assert.That(active["authorization_reference"],                   Is.Null);
                Assert.That(active["cdr_token"]?.Value<String>("uid"),           Is.EqualTo(Cards.UID));
                Assert.That(active["cdr_token"]?.Value<String>("type"),          Is.EqualTo("RFID"));
                Assert.That(active["cdr_token"]?.Value<String>("contract_id"),   Is.EqualTo("DE-GDF-C12345678-X"));
                Assert.That(active.Value<String>("location_id"),                 Is.EqualTo("LOC1"));
                Assert.That(active.Value<String>("evse_uid"),                    Is.EqualTo("cs001-1"));
                Assert.That(active.Value<String>("connector_id"),                Is.EqualTo("1"));
                Assert.That(active.Value<Decimal>("kwh"),                        Is.Zero);
                Assert.That(active["end_date_time"],                             Is.Null, "A session that runs has no end.");
                Assert.That(ChargeOf()?.CDRState,                                Is.Null, "A transaction that runs has no charge detail record.");
            });

            await Event("Ended", 1, 11_000, start + TimeSpan.FromHours(1));
            await Sent();

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).Any(session => session.Value<String>("status") == "COMPLETED"),
                                            "The EMSP was not told that the session ended.");

            var completed  = Cards.SessionsOf(emsp).Last();
            var cdr        = Cards.CDRsOf(emsp).Single();

            Assert.Multiple(() => {

                Assert.That(completed.Value<String>("id"),                       Is.EqualTo(active.Value<String>("id")), "One transaction is one session.");
                Assert.That(completed.Value<Decimal>("kwh"),                     Is.EqualTo(10m));
                Assert.That(completed["end_date_time"],                          Is.Not.Null);
                Assert.That(completed["total_cost"]?.ToString(),                 Is.EqualTo(cdr["total_cost"]?.ToString()));

                Assert.That(cdr.Value<String>("id"),                             Is.EqualTo(OCPIv2_3_0.CDRIdOf(ChargeOf()!).ToString()));
                Assert.That(cdr.Value<String>("session_id"),                     Is.EqualTo(active.Value<String>("id")));
                Assert.That(cdr.Value<String>("auth_method"),                    Is.EqualTo("WHITELIST"));
                Assert.That(cdr["cdr_token"]?.Value<String>("uid"),              Is.EqualTo(Cards.UID));
                Assert.That(cdr["cdr_location"]?.Value<String>("id"),            Is.EqualTo("LOC1"));
                Assert.That(cdr["cdr_location"]?.Value<String>("evse_uid"),      Is.EqualTo("cs001-1"));
                Assert.That(cdr.Value<Decimal>("total_energy"),                  Is.EqualTo(10m));

                // 4.90 with 19% VAT in it.
                Assert.That(cdr["total_cost"]?.Value<Decimal>("before_taxes"),   Is.EqualTo(4.12m).Within(0.01m), cdr["total_cost"]?.ToString());
                Assert.That(cdr["tariffs"]?.Single().Value<String>("id"),        Is.EqualTo("TICKET"));

                Assert.That(ChargeOf()!.Samples,                                 Is.Empty, "What the meter read is let go of once the record was taken.");
                Assert.That(ChargeOf()!.EnergyWh,                                Is.EqualTo(10_000));

            });

        }

        #endregion

        #region ACardItsPartnerWasAskedOfSaysSo()

        /// <summary>
        /// A card whose partner wants to be asked: the session and the charge
        /// detail record say AUTH_REQUEST, and what the partner calls its
        /// permission - also where the station asked before, and the
        /// transaction goes by that answer.
        /// </summary>
        [Test]
        public async Task ACardItsPartnerWasAskedOfSaysSo()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL, Whitelist: "NEVER");

            var asked = await AskTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "Authorize", new JObject(new JProperty("idToken", Cards.Token()))));

            Assert.That(asked[2]?["idTokenInfo"]?.Value<String>("status"), Is.EqualTo("Accepted"), asked.ToString());

            await Event("Started", 0, 1_000);
            await Event("Ended",   1, 2_000);
            await Sent();

            var cdr = Cards.CDRsOf(emsp).Single();

            Assert.Multiple(() => {
                Assert.That(emsp.Asked,                                         Is.EqualTo(new[] { Cards.UID }), "The partner was asked twice of one start.");
                Assert.That(cdr.Value<String>("auth_method"),                   Is.EqualTo("AUTH_REQUEST"));
                Assert.That(cdr.Value<String>("authorization_reference"),       Is.EqualTo(StubEMSP.Reference));
                Assert.That(Cards.SessionsOf(emsp).Select(session => session.Value<String>("auth_method")),
                            Has.All.EqualTo("AUTH_REQUEST"));
                Assert.That(Cards.SessionsOf(emsp).Select(session => session.Value<String>("authorization_reference")),
                            Has.All.EqualTo(StubEMSP.Reference));
            });

        }

        #endregion

        #region ACardTurnedAwayIsNoCharge(...)

        /// <summary>
        /// A card its partner calls not valid, or does not allow when asked, and
        /// a card nobody sent, are no charge: no session, no charge detail
        /// record.
        /// </summary>
        [TestCase("not valid")]
        [TestCase("not allowed")]
        [TestCase("nobody's")]
        public async Task ACardTurnedAwayIsNoCharge(String Card)
        {

            await using var emsp = await StubEMSP.Start();

            emsp.Allowed = "BLOCKED";

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();

            if (Card != "nobody's")
                await Cards.Push(BaseURL,
                                 Whitelist:  Card == "not allowed" ? "NEVER" : "ALLOWED",
                                 Valid:      Card != "not valid");

            var told = await Event("Started", 0, 1_000);

            await Event("Ended", 1, 2_000);

            // Nothing to wait for: what is not kept never shows.
            await Task.Delay(1000);

            Assert.Multiple(() => {
                Assert.That(told["idTokenInfo"]?.Value<String>("status"),  Is.Not.EqualTo("Accepted"), told.ToString());
                Assert.That(CSMS.CardCharges,                              Is.Empty);
                Assert.That(Cards.SessionsOf(emsp),                        Is.Empty);
                Assert.That(Cards.CDRsOf(emsp),                            Is.Empty);
            });

        }

        #endregion

        #region TheSessionIsToldOnceAMinuteAtMost()

        /// <summary>
        /// A station that says what its meter reads all the time does not have
        /// the partner told each time: once a minute, and then the latest.
        /// </summary>
        [Test]
        public async Task TheSessionIsToldOnceAMinuteAtMost()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL);

            await Event("Started", 0, 1_000);

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).Length == 1, "The EMSP was not told of the session.");

            for (var i = 1; i <= 5; i++)
                await Event("Updated", i, 1_000 + i * 100);

            await CSMS.SweepCardChargesNow();
            await Task.Delay(1000);

            Assert.That(Cards.SessionsOf(emsp), Has.Length.EqualTo(1), "The EMSP was told of every reading.");

            clock.Advance(TimeSpan.FromSeconds(61));

            // The station says nothing more: the sweep tells what it said last.
            await CSMS.SweepCardChargesNow();

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).Length == 2, "The EMSP was not told how the session went on.");

            Assert.Multiple(() => {
                Assert.That(Cards.SessionsOf(emsp).Last().Value<Decimal>("kwh"),    Is.EqualTo(0.5m));
                Assert.That(Cards.SessionsOf(emsp).Last().Value<String>("status"),  Is.EqualTo("ACTIVE"));
            });

            // Nothing new, nothing to tell.
            clock.Advance(TimeSpan.FromSeconds(61));

            await CSMS.SweepCardChargesNow();
            await Task.Delay(1000);

            Assert.That(Cards.SessionsOf(emsp), Has.Length.EqualTo(2), "The EMSP was told of nothing new.");

        }

        #endregion

        #region ACardShownAfterTheCableIsTheChargesFromThenOn()

        /// <summary>
        /// A station that starts its transaction with the cable names its EVSE
        /// and what its meter reads before the card is shown, and not again: the
        /// charge has both.
        /// </summary>
        [Test]
        public async Task ACardShownAfterTheCableIsTheChargesFromThenOn()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL);

            await Event("Started", 0, 1_000, But: payload => {
                payload.Remove("idToken");
                payload["triggerReason"]                     = "CablePluggedIn";
                payload["transactionInfo"]!["chargingState"] = "EVConnected";
            });

            Assert.That(CSMS.CardCharges, Is.Empty, "A cable is no card.");

            await Event("Updated", 1, 0, But: payload => {
                payload.Remove("evse");
                payload.Remove("meterValue");
                payload["triggerReason"] = "Authorized";
                payload["idToken"]       = Cards.Token();
            });

            await Event("Ended", 2, 4_000, But: payload => payload.Remove("evse"));
            await Sent();

            var cdr = Cards.CDRsOf(emsp).Single();

            Assert.Multiple(() => {
                Assert.That(cdr["cdr_location"]?.Value<String>("evse_uid"),  Is.EqualTo("cs001-1"));
                Assert.That(cdr.Value<Decimal>("total_energy"),              Is.EqualTo(3m));
            });

        }

        #endregion

        #region ACardShownToATransactionOfATicketIsNoCharge()

        /// <summary>
        /// A transaction started with a charging ticket is its EMSP's, and one
        /// charge detail record: a card that is shown to it later does not make
        /// it a second.
        /// </summary>
        [TestCase("StopAuthorized")]
        [TestCase("Authorized")]
        public async Task ACardShownToATransactionOfATicketIsNoCharge(String TriggerReason)
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL);

            await SendToTheCSMS(ChargingTickets.TransactionEvent("Started", "T1", 0, 1_000));

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1") is not null,
                                            "The transaction of the ticket was not kept.");

            var told = await Event("Updated", 1, 2_000, But: payload => {
                payload["triggerReason"] = TriggerReason;
                payload["idToken"]       = Cards.Token();
            });

            await Event("Ended", 2, 2_000);

            await StationsAtLocations.Until(() => CSMS.TicketUseOf("cs001", "T1")?.CDRState == TicketCDRStates.Sent,
                                            "The charge detail record of the ticket was not taken.");

            await Task.Delay(500);

            Assert.Multiple(() => {
                Assert.That(told["idTokenInfo"]?.Value<String>("status"),            Is.EqualTo("Accepted"), told.ToString());
                Assert.That(CSMS.CardCharges,                                        Is.Empty);
                Assert.That(Cards.CDRsOf(emsp).Single()["cdr_token"]?.Value<String>("type"), Is.EqualTo("APP_USER"));
            });

        }

        #endregion

        #region ACDRNotTakenIsSentAgain()

        /// <summary>
        /// A charge detail record its partner does not take is sent again, as it
        /// was made, once it is time to - and once only.
        /// </summary>
        [Test]
        public async Task ACDRNotTakenIsSentAgain()
        {

            await using var emsp = await StubEMSP.Start();

            emsp.Refuse = 1;

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL);

            await Event("Started", 0, 1_000);
            await Event("Ended",   1, 2_000);

            await StationsAtLocations.Until(() => ChargeOf()?.CDRAttempts == 1, "The charge detail record was not refused.");

            Assert.Multiple(() => {
                Assert.That(ChargeOf()!.CDRState,    Is.EqualTo(TicketCDRStates.Pending));
                Assert.That(ChargeOf()!.CDRProblem,  Does.Contain("Not now."));
            });

            await CSMS.SweepCardChargesNow();

            Assert.That(Cards.CDRsOf(emsp), Is.Empty, "It was sent again at once.");

            clock.Advance(TimeSpan.FromSeconds(61));

            await CSMS.SweepCardChargesNow();
            await Sent();
            await CSMS.SweepCardChargesNow();

            Assert.That(Cards.CDRsOf(emsp), Has.Length.EqualTo(1));

        }

        #endregion

        #region AChargeGoesOnAfterARestart()

        /// <summary>
        /// The CSMS is started anew while a card charges: the charge goes on as
        /// the one it was, with the energy from its start, and is one session
        /// and one charge detail record.
        /// </summary>
        [Test]
        public async Task AChargeGoesOnAfterARestart()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL, Whitelist: "NEVER");

            await Event("Started", 0, 1_000);
            await Event("Updated", 1, 3_000);

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).Length > 0, "The EMSP was not told of the session.");

            await RestartTheCSMS();
            await ReconnectTheStation((action, payload, n) => []);

            Assert.That(ChargeOf()?.EnergyWh, Is.EqualTo(2_000), "The charge was not read back.");

            await Event("Ended", 2, 6_000);
            await Sent();

            var cdr = Cards.CDRsOf(emsp).Single();

            Assert.Multiple(() => {
                Assert.That(cdr.Value<Decimal>("total_energy"),            Is.EqualTo(5m));
                Assert.That(cdr.Value<String>("auth_method"),              Is.EqualTo("AUTH_REQUEST"));
                Assert.That(cdr.Value<String>("authorization_reference"),  Is.EqualTo(StubEMSP.Reference));
                Assert.That(cdr.Value<String>("session_id"),               Is.EqualTo(Cards.SessionsOf(emsp)[0].Value<String>("id")));
            });

        }

        #endregion

        #region AnEndNotSettledBeforeACrashIsSettledAfterIt()

        /// <summary>
        /// A CSMS that went down between the end of a charge and its charge
        /// detail record makes it after the next start.
        /// </summary>
        [Test]
        public async Task AnEndNotSettledBeforeACrashIsSettledAfterIt()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL);

            await Event("Started", 0, 1_000);
            await Event("Ended",   1, 4_000);
            await Sent();

            lock (emsp.CDRs)
                emsp.CDRs.Clear();

            // The file as it was between the two.
            var file = Path.Combine(Directory, CSMS.RoamingChargesDirectoryName, CSMS.CardChargesFileName);

            await RestartTheCSMS(WhileStopped: () => {

                var json    = JObject.Parse(File.ReadAllText(file));
                var charge  = (JObject) json["charges"]!.Single();

                foreach (var name in new[] { "cdr", "cdrState", "cdrSent" })
                    charge.Remove(name);

                File.WriteAllText(file, json.ToString());

            });

            Assert.That(ChargeOf()?.CDRState, Is.Null);

            await CSMS.SweepCardChargesNow();
            await Sent();

            Assert.That(Cards.CDRsOf(emsp).Single().Value<Decimal>("total_energy"), Is.EqualTo(3m));

        }

        #endregion

        #region AStationAtNoLocationIsNoSessionAndNoCDR()

        /// <summary>
        /// A station that stands at no location: the charge is kept, and is
        /// neither a session nor a charge detail record - and says why, once.
        /// </summary>
        [Test]
        public async Task AStationAtNoLocationIsNoSessionAndNoCDR()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await Cards.Push(BaseURL);

            await Event("Started", 0, 1_000);
            await Event("Ended",   1, 2_000);

            await StationsAtLocations.Until(() => ChargeOf()?.CDRState is not null, "The end of the charge was not settled.");

            using var admin  = await SignedIn();
            var all          = await GetJSON(admin, "/api/v1/card-charges");
            var one          = await GetJSON(admin, "/api/v1/card-charges/cs001/T1");

            Assert.Multiple(() => {

                Assert.That(ChargeOf()!.CDRState,        Is.EqualTo(TicketCDRStates.None));
                Assert.That(ChargeOf()!.CDRProblem,      Does.Contain("stands at no location"));
                Assert.That(ChargeOf()!.SessionProblem,  Does.Contain("stands at no location"));
                Assert.That(Cards.SessionsOf(emsp),      Is.Empty);
                Assert.That(Cards.CDRsOf(emsp),          Is.Empty);

                Assert.That(all["charges"]?.Single().Value<String>("transactionId"),  Is.EqualTo("T1"));
                Assert.That(all["charges"]?.Single()["samples"],                      Is.Null, "The list says what the meter read.");
                Assert.That(one["card"]?.Value<String>("uid"),                        Is.EqualTo(Cards.UID));
                Assert.That(one["samples"]?.Count(),                                  Is.GreaterThan(1));

                Assert.That(CSMS.Log.Recent(500).Count(entry => entry.Message.Contains("is no session")),  Is.EqualTo(1));

                // What is said of the charge: that a partner pushed the card is
                // said elsewhere.
                Assert.That(CSMS.Log.Recent(500).Select(entry => entry.Message).Where(message => message.StartsWith("The transaction ") ||
                                                                                                message.StartsWith("The card ")).ToArray(),
                            Has.Length.GreaterThanOrEqualTo(4).And.None.Contains(Cards.UID),
                            "The log says a card's whole UID.");

            });

            Assert.That((await admin.GetAsync("/api/v1/card-charges/cs001/T9")).StatusCode, Is.EqualTo(System.Net.HttpStatusCode.NotFound));

        }

        #endregion

        #region ACardOfAPartnerOfAnOlderOCPIIsNoCDR()

        /// <summary>
        /// A card pushed over OCPI 2.2.1 by a partner that is none of OCPI
        /// 2.3.0: it charges, and the CSMS says that nobody is billed.
        /// </summary>
        [Test]
        public async Task ACardOfAPartnerOfAnOlderOCPIIsNoCDR()
        {

            var added = await CSMS.AddRemotePartyAsync(new JObject(
                                       new JProperty("version",      "2.2.1"),
                                       new JProperty("countryCode",  "DE"),
                                       new JProperty("partyId",      "GDF"),
                                       new JProperty("role",         "EMSP"),
                                       new JProperty("name",         "Test EMSP")
                                   ));

            Assert.That(added.Success, Is.True, added.Message);

            await AtLOC1();
            await Cards.Push(BaseURL, Version: "2.2.1", Token: added.Data!.Value<String>("ourToken")!);

            var told = await Event("Started", 0, 1_000);

            await Event("Ended", 1, 2_000);

            await StationsAtLocations.Until(() => ChargeOf()?.CDRState is not null, "The end of the charge was not settled.");

            Assert.Multiple(() => {
                Assert.That(told["idTokenInfo"]?.Value<String>("status"),  Is.EqualTo("Accepted"));
                Assert.That(ChargeOf()!.Card.Version,                      Is.EqualTo("2.2.1"));
                Assert.That(ChargeOf()!.CDRState,                          Is.EqualTo(TicketCDRStates.None));
                Assert.That(ChargeOf()!.CDRProblem,                        Does.Contain("a partner of OCPI 2.2.1 alone"));
            });

        }

        #endregion

        #region ACardOfAPartnerThatMovedToThisOCPIIsBilled()

        /// <summary>
        /// A card pushed over OCPI 2.2.1 by a partner that is one of OCPI 2.3.0
        /// since: its session and its charge detail record go to it over OCPI
        /// 2.3.0.
        /// </summary>
        [Test]
        public async Task ACardOfAPartnerThatMovedToThisOCPIIsBilled()
        {

            await using var emsp = await StubEMSP.Start();

            var added = await CSMS.AddRemotePartyAsync(new JObject(
                                       new JProperty("version",      "2.2.1"),
                                       new JProperty("countryCode",  "DE"),
                                       new JProperty("partyId",      "GDF"),
                                       new JProperty("role",         "EMSP"),
                                       new JProperty("name",         "Test EMSP")
                                   ));

            Assert.That(added.Success, Is.True, added.Message);

            await AtLOC1();
            await Cards.Push(BaseURL, Version: "2.2.1", Token: added.Data!.Value<String>("ourToken")!);

            var removed = await CSMS.RemoveRemotePartyAsync("2.2.1", "DE-GDF_EMSP");

            Assert.That(removed.Success, Is.True, removed.Message);

            await ChargingTickets.AddTheEMSP(CSMS, emsp);

            await Event("Started", 0, 1_000);
            await Event("Ended",   1, 2_000);
            await Sent();

            Assert.Multiple(() => {
                Assert.That(ChargeOf()!.Card.Version,                                            Is.EqualTo("2.2.1"));
                Assert.That(Cards.CDRsOf(emsp).Single()["cdr_token"]?.Value<String>("uid"),      Is.EqualTo(Cards.UID));
                Assert.That(Cards.CDRsOf(emsp).Single().Value<String>("session_id"),             Is.Not.Null);
            });

        }

        #endregion

        #region AChargeThatNeverEndsIsGivenUp()

        /// <summary>
        /// A charge nothing was heard of for a month is let go of: its session
        /// is INVALID, and it is no charge detail record.
        /// </summary>
        [Test]
        public async Task AChargeThatNeverEndsIsGivenUp()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);
            await AtLOC1();
            await Cards.Push(BaseURL);

            await Event("Started", 0, 1_000);

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).Length == 1, "The EMSP was not told of the session.");

            clock.Advance(TimeSpan.FromDays(31));

            await CSMS.SweepCardChargesNow();

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).LastOrDefault()?.Value<String>("status") == "INVALID",
                                            "The EMSP was not told that the session is none.");

            Assert.Multiple(() => {
                Assert.That(CSMS.CardCharges,        Is.Empty);
                Assert.That(Cards.CDRsOf(emsp),      Is.Empty);
            });

        }

        #endregion

    }


    /// <summary>
    /// The same of a station of OCPP 1.6: StartTransaction, MeterValues and
    /// StopTransaction.
    /// </summary>
    [TestFixture]
    public class CardChargesOfOCPP16Tests : AConnectedStationTests
    {

        #region (override) Subprotocol / Configuration

        protected override String Subprotocol
            => "ocpp1.6";

        protected override JObject Configuration
            => ChargingTickets.Configuration(base.Configuration);

        #endregion

        #region (private) Ask16(Action, Payload)

        private async Task<JObject> Ask16(String Action, JObject Payload)
        {

            var answer = await AskTheCSMS(new JArray(2, Guid.NewGuid().ToString(), Action, Payload));

            Assert.That(answer[0]!.Value<Int32>(), Is.EqualTo(3), answer.ToString());

            return (JObject) answer[2]!;

        }

        private static String Time(DateTimeOffset At)
            => At.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

        #endregion

        #region ACardChargeOfOCPP16IsASessionAndThenACDR()

        /// <summary>
        /// A transaction of OCPP 1.6 started with a card is a session and a
        /// charge detail record as one of OCPP 2.1 is; readings that name no
        /// transaction are not taken for its own.
        /// </summary>
        [Test]
        public async Task ACardChargeOfOCPP16IsASessionAndThenACDR()
        {

            await using var emsp = await StubEMSP.Start();

            await ChargingTickets.AddTheEMSP(CSMS, emsp);

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await Ask16("StatusNotification", new JObject(
                            new JProperty("connectorId",  1),
                            new JProperty("errorCode",    "NoError"),
                            new JProperty("status",       "Available"),
                            new JProperty("timestamp",    Time(DateTimeOffset.UtcNow))
                        ));

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1") is not null,
                                            "The EVSE of the station was not made.");

            await Cards.Push(BaseURL, Whitelist: "NEVER");

            var start    = DateTimeOffset.UtcNow.AddHours(-1);
            var started  = await Ask16("StartTransaction", new JObject(
                                           new JProperty("connectorId",  1),
                                           new JProperty("idTag",        Cards.UID),
                                           new JProperty("meterStart",   2_000),
                                           new JProperty("timestamp",    Time(start))
                                       ));

            Assert.That(started["idTagInfo"]?.Value<String>("status"), Is.EqualTo("Accepted"), started.ToString());

            var transactionId = started.Value<Int32>("transactionId");

            JObject Values(Int32 Wh, Boolean Named)
            {

                var values = new JObject(
                                 new JProperty("connectorId",  1),
                                 new JProperty("meterValue",   new JArray(new JObject(
                                     new JProperty("timestamp",     Time(start.AddMinutes(30))),
                                     new JProperty("sampledValue",  new JArray(new JObject(new JProperty("value", Wh.ToString()))))
                                 )))
                             );

                if (Named)
                    values.Add("transactionId", transactionId);

                return values;

            }

            await Ask16("MeterValues", Values(90_000, Named: false));
            await Ask16("MeterValues", Values( 5_000, Named: true));

            await StationsAtLocations.Until(() => CSMS.CardChargeOf("cs001", transactionId.ToString())?.EnergyWh == 3_000,
                                            "The reading of the transaction was not taken.");

            await Ask16("StopTransaction", new JObject(
                            new JProperty("transactionId",  transactionId),
                            new JProperty("meterStop",      9_000),
                            new JProperty("timestamp",      Time(start.AddHours(1))),
                            new JProperty("reason",         "Local")
                        ));

            await StationsAtLocations.Until(() => CSMS.CardChargeOf("cs001", transactionId.ToString())?.CDRState == TicketCDRStates.Sent,
                                            $"The charge detail record was not taken: {CSMS.CardChargeOf("cs001", transactionId.ToString())?.CDRProblem}");

            await StationsAtLocations.Until(() => Cards.SessionsOf(emsp).Any(session => session.Value<String>("status") == "COMPLETED"),
                                            "The EMSP was not told that the session ended.");

            var cdr = Cards.CDRsOf(emsp).Single();

            Assert.Multiple(() => {
                Assert.That(cdr.Value<Decimal>("total_energy"),              Is.EqualTo(7m));
                Assert.That(cdr.Value<String>("auth_method"),                Is.EqualTo("AUTH_REQUEST"));
                Assert.That(cdr.Value<String>("authorization_reference"),    Is.EqualTo(StubEMSP.Reference));
                Assert.That(cdr["cdr_token"]?.Value<String>("uid"),          Is.EqualTo(Cards.UID));
                Assert.That(cdr["cdr_location"]?.Value<String>("evse_uid"),  Is.EqualTo("cs001-1"));
                Assert.That(cdr.Value<String>("session_id"),                 Is.EqualTo(Cards.SessionsOf(emsp)[0].Value<String>("id")));
                Assert.That(CSMS.TicketUses,                                 Is.Empty);
            });

        }

        #endregion

    }


    /// <summary>
    /// What a charge keeps of what its meter said.
    /// </summary>
    [TestFixture]
    public class RoamingChargeSampleTests
    {

        #region ALongChargeKeepsItsFirstAndItsLatestReading()

        /// <summary>
        /// However many readings a station sends, the first and the latest are
        /// kept - the energy between them is what is billed -, and every change
        /// of whether the car charges.
        /// </summary>
        [Test]
        public void ALongChargeKeepsItsFirstAndItsLatestReading()
        {

            var start   = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
            var charge  = new CardCharge("cs001", "T1", "ocpp2.1",
                                         new AcceptedCard("2.3.0", "DE", "GDF", Cards.UID, "RFID", "DE-GDF-C12345678-X", false, null),
                                         start, start);

            for (var i = 0; i < 10_000; i++)
            {

                charge.AddReading(start.AddSeconds(i), 1_000 + i);

                if (i is 2_001 or 7_001)
                    charge.AddSample(new ChargeSample(start.AddSeconds(i), charge.EnergyWh, i == 7_001));

            }

            Assert.Multiple(() => {
                Assert.That(charge.Samples.Count,                                       Is.LessThanOrEqualTo(RoamingCharge.MaxSamples));
                Assert.That(charge.Samples[0].EnergyWh,                                 Is.Zero);
                Assert.That(charge.Samples[^1].EnergyWh,                                Is.EqualTo(9_999));
                Assert.That(charge.Samples.Where(sample => sample.Charging.HasValue).
                                           Select(sample => sample.Charging),           Is.EqualTo(new Boolean?[] { false, true }));
                Assert.That(charge.Samples.Select(sample => sample.At),                 Is.Ordered);
            });

            Assert.That(CardCharge.TryParse(JObject.Parse(charge.ToJSON().ToString()), out _), Is.True);

        }

        #endregion

    }

}
