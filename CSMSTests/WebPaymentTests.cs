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

using System.Net;
using System.Net.WebSockets;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using cloud.charging.open.CSMS.Configuration;
using cloud.charging.open.CSMS.WebPayments;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    #region WebPaymentsConfigurationTests

    /// <summary>
    /// The "webPayments" section of the configuration file.
    /// </summary>
    [TestFixture]
    public class WebPaymentsConfigurationTests
    {

        private const String Secret = "a-shared-secret-of-the-station";

        private static JObject Station(String PayId, String Station, String SharedSecret = Secret)

            => new (
                   new JProperty("payId",         PayId),
                   new JProperty("station",       Station),
                   new JProperty("sharedSecret",  SharedSecret)
               );

        [Test]
        public void ASectionIsRead()
        {

            var json = new JObject(
                           new JProperty("enabled",        true),
                           new JProperty("port",           2353),
                           new JProperty("publicBaseURL",  "https://pay.example.org"),
                           new JProperty("stations",       new JArray(
                                                               Station("DE*GEF*S1", "cs001")
                                                           ))
                       );

            Assert.That(WebPaymentsConfiguration.TryParse(json, out var configuration, out var error), Is.True, error);

            Assert.That(configuration!.Enabled,                     Is.True);
            Assert.That(configuration.Port?.ToUInt16(),             Is.EqualTo(2353));
            Assert.That(configuration.StationsOrNone,               Has.Count.EqualTo(1));
            Assert.That(configuration.StationsOrNone[0].PayId,      Is.EqualTo("DE*GEF*S1"));
            Assert.That(configuration.StationsOrNone[0].Validity,   Is.EqualTo(TimeSpan.FromSeconds(30)));
            Assert.That(configuration.StationsOrNone[0].Length,     Is.EqualTo(12));

            // Said in a log line, the secret is not.
            Assert.That(configuration.ToString(),                   Does.Not.Contain(Secret));

        }

        [Test]
        public void TwoStationsCannotShareAPayId()
        {

            var json = new JObject(
                           new JProperty("stations", new JArray(
                               Station("S1", "cs001"),
                               Station("s1", "cs002")
                           ))
                       );

            Assert.That(WebPaymentsConfiguration.TryParse(json, out _, out var error), Is.False);
            Assert.That(error, Is.Not.Null);

        }

        [Test]
        public void AStationIsNamedOnce()
        {

            var json = new JObject(
                           new JProperty("stations", new JArray(
                               Station("S1", "cs001"),
                               Station("S2", "cs001")
                           ))
                       );

            Assert.That(WebPaymentsConfiguration.TryParse(json, out _, out _), Is.False);

        }

        [Test]
        public void APayIdGoesIntoAPathAsItIs()
        {

            foreach (var payId in new[] { "S/1", "S 1", "S?1", "", new String('S', 65) })
                Assert.That(WebPaymentsConfiguration.TryParse(new JObject(new JProperty("stations", new JArray(Station(payId, "cs001")))), out _, out _),
                            Is.False,
                            $"'{payId}' was taken");

        }

        [Test]
        public void AShortSecretIsRefused()
        {

            Assert.That(WebPaymentsConfiguration.TryParse(new JObject(new JProperty("stations", new JArray(Station("S1", "cs001", "too-short")))), out _, out _),
                        Is.False);

        }

    }

    #endregion

    #region WebPaymentCodesTests

    /// <summary>
    /// The check of the code a station puts into its QR code.
    /// </summary>
    [TestFixture]
    public class WebPaymentCodesTests
    {

        private static readonly WebPaymentStation  station  = new ("S1", NetworkingNode_Id.Parse("cs001"), "a-shared-secret-of-the-station", null, null, null);
        private static readonly DateTimeOffset     now      = new (2026, 12, 6, 12, 0, 10, TimeSpan.Zero);

        internal static String CodeOf(WebPaymentStation Station, DateTimeOffset At)

            => TOTPGenerator.GenerateTOTPs(Station.SharedSecret, Station.Validity, Station.Length, TOTPTimestamp: At).Current;

        [Test]
        public void TheCodeOnScreenIsGood()
        {
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now),                                   now), Is.EqualTo(CodeVerdict.Valid));
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now - station.Validity),                now), Is.EqualTo(CodeVerdict.Valid));
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now + station.Validity),                now), Is.EqualTo(CodeVerdict.Valid));
            Assert.That(WebPaymentCodes.Check(station, " " + CodeOf(station, now) + " ",                       now), Is.EqualTo(CodeVerdict.Valid));
        }

        [Test]
        public void ACodeLeftLyingHasExpired()
        {
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now - station.Validity * 2),            now), Is.EqualTo(CodeVerdict.Expired));
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now - station.Validity * 10),           now), Is.EqualTo(CodeVerdict.Expired));
        }

        [Test]
        public void ACodeOfLongAgoIsNoneAtAll()
        {
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now - station.Validity * (WebPaymentCodes.ExpiredSlots + 5)), now),
                        Is.EqualTo(CodeVerdict.Invalid));
        }

        [Test]
        public void AnotherStationsCodeIsNoneAtAll()
        {

            var other = station with { SharedSecret = "the-shared-secret-of-another-one" };

            Assert.That(WebPaymentCodes.Check(station, CodeOf(other, now), now), Is.EqualTo(CodeVerdict.Invalid));

        }

        [Test]
        public void NoCodeIsNoneAtAll()
        {
            Assert.That(WebPaymentCodes.Check(station, null,                                  now), Is.EqualTo(CodeVerdict.Invalid));
            Assert.That(WebPaymentCodes.Check(station, "",                                    now), Is.EqualTo(CodeVerdict.Invalid));
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now)[..^1],            now), Is.EqualTo(CodeVerdict.Invalid));
            Assert.That(WebPaymentCodes.Check(station, CodeOf(station, now) + "x",            now), Is.EqualTo(CodeVerdict.Invalid));
        }

    }

    #endregion


    /// <summary>
    /// A CSMS with its web payment server, and a charging station connected
    /// to it - and what the tests of the payment page do with them.
    /// </summary>
    public abstract class AWebPaymentTests : AConnectedStationTests
    {

        #region Data

        protected const String  PayId         = "DE*GEF*S1";
        protected const String  OfflinePayId  = "DE*GEF*S9";
        protected const String  Secret        = "a-shared-secret-of-the-station";
        protected const String  TariffId      = "ADHOC";

        protected static readonly WebPaymentStation  station  = new (PayId, NetworkingNode_Id.Parse("cs001"), Secret, null, null, null);

        #endregion

        #region (override) Configuration

        /// <summary>
        /// The station cs001 at a location of OCPI 2.3.0, sold at by its pay id;
        /// and cs999, which is never connected.
        /// </summary>
        protected override JObject Configuration
        {
            get
            {

                var configuration = StationsAtLocations.With230(base.Configuration);

                configuration["webPayments"] = new JObject(
                                                   new JProperty("enabled",   true),
                                                   new JProperty("address",   "127.0.0.1"),
                                                   new JProperty("port",      TestPorts.Free().ToUInt16()),
                                                   new JProperty("paymentProvider", PaymentProvider),
                                                   new JProperty("stations",  new JArray(
                                                       new JObject(
                                                           new JProperty("payId",         PayId),
                                                           new JProperty("station",       "cs001"),
                                                           new JProperty("sharedSecret",  Secret),
                                                           new JProperty("tariffId",      TariffId)
                                                       ),
                                                       new JObject(
                                                           new JProperty("payId",         OfflinePayId),
                                                           new JProperty("station",       "cs999"),
                                                           new JProperty("sharedSecret",  Secret + "-9"),
                                                           new JProperty("tariffId",      TariffId)
                                                       )
                                                   ))
                                               );

                return configuration;

            }
        }

        /// <summary>
        /// Who takes the money: nobody, unless a fixture says otherwise.
        /// </summary>
        protected virtual String? PaymentProvider
            => null;

        #endregion


        #region (private) The station, its location and its price

        protected Task StatusNotification(Int32 EVSEId, String Status)

            => SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                                 new JProperty("timestamp",        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                 new JProperty("connectorStatus",  Status),
                                 new JProperty("evseId",           EVSEId),
                                 new JProperty("connectorId",      1)
                             )));

        /// <summary>
        /// The station at its location, its EVSE 1 standing as said.
        /// </summary>
        protected async Task AtTheLocation(String Status = "Available")
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await StatusNotification(1, Status);

            var expected = Status == "Available" ? "AVAILABLE" : "CHARGING";

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1")?.Value<String>("status") == expected,
                                            $"the EVSE never stood {expected}");

        }

        /// <summary>
        /// An ad hoc tariff of 49 cents a kWh, VAT included.
        /// </summary>
        protected async Task WithAPrice()
        {

            var added = await StationsAtLocations.Of(CSMS).CommonAPI.AddTariff(
                                  new V.Tariff(
                                      CSMS.PartyId.CountryCode,
                                      CSMS.PartyId.PartyId,
                                      Tariff_Id.Parse(TariffId),
                                      Currency.EUR,
                                      [ new V.TariffElement(new V.PriceComponent(TariffDimension.ENERGY, 0.49m, 19m)) ],
                                      V.TaxIncluded.Yes,
                                      TariffType.AD_HOC_PAYMENT
                                  )
                              );

            Assert.That(added.IsSuccess, Is.True, added.ErrorResponse);

        }

        #endregion

        #region (private) The phone

        protected HttpClient Phone()

            => new () {
                   BaseAddress = new Uri($"http://127.0.0.1:{CSMS.WebPaymentPort!.Value.ToUInt16()}/")
               };

        protected static String Code(DateTimeOffset At)
            => WebPaymentCodesTests.CodeOf(station, At);

        protected async Task<(HttpResponseMessage Response, String Body)> Check(HttpClient  Phone,
                                                                               String      PayId,
                                                                               String      EVSEId,
                                                                               String      Code)
        {

            var response = await Phone.PostAsync("api/check",
                                                 new StringContent(new JObject(
                                                                       new JProperty("payId",   PayId),
                                                                       new JProperty("evseId",  EVSEId),
                                                                       new JProperty("totp",    Code)
                                                                   ).ToString(),
                                                                   Encoding.UTF8,
                                                                   "application/json"));

            return (response, await response.Content.ReadAsStringAsync());

        }

        #endregion


        /// <summary>
        /// Now, as the CSMS reads the time.
        /// </summary>
        protected DateTimeOffset Now
            => CSMS.TimeProvider.GetUtcNow();

    }


    /// <summary>
    /// The web payment server of a CSMS, with a charging station connected
    /// to it: what a phone that scanned the station's QR code is told.
    /// </summary>
    public class WebPaymentServerTests : AWebPaymentTests
    {

        #region AGoodCodeShowsTheChargingPointAndItsPrice()

        [Test]
        public async Task AGoodCodeShowsTheChargingPointAndItsPrice()
        {

            await AtTheLocation();
            await WithAPrice();

            using var phone = Phone();

            var (response, body) = await Check(phone, PayId, "1", Code(Now));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), body);
            Assert.That(response.Headers.CacheControl?.NoStore, Is.True);

            var view = JObject.Parse(body);

            Assert.That(view.Value<Boolean>("ok"),                          Is.True, body);
            Assert.That(view.Value<String>("session"),                      Has.Length.GreaterThanOrEqualTo(16));
            Assert.That(view["evse"]?.Value<String>("id"),                  Is.EqualTo("1"));
            Assert.That(view["evse"]?.Value<String>("status"),              Is.EqualTo("AVAILABLE"));
            Assert.That(view["station"]?["location"]?.Value<String>("city"), Is.EqualTo("Jena"));
            Assert.That(view["tariff"]?.Value<String>("id"),                Is.EqualTo(TariffId));
            Assert.That(view["tariff"]?.Value<String>("currency"),          Is.EqualTo("EUR"));
            Assert.That(view["tariff"]?["now"]?[0]?.Value<String>("dimension"), Is.EqualTo("ENERGY"));
            Assert.That(body,                                                Does.Contain("\"gross\":0.49,"));
            Assert.That(view["payment"]?.Value<Boolean>("available"),       Is.False);

            // The page asks again by the session, not by the code.
            var again = JObject.Parse(await phone.GetStringAsync($"api/sessions/{Uri.EscapeDataString(view.Value<String>("session")!)}"));

            Assert.That(again.Value<Boolean>("ok"),       Is.True, again.ToString());
            Assert.That(again.Value<String>("session"),   Is.EqualTo(view.Value<String>("session")));

        }

        #endregion

        #region AWrongCodeAndAnUnknownStationLookTheSame()

        [Test]
        public async Task AWrongCodeAndAnUnknownStationLookTheSame()
        {

            await AtTheLocation();
            await WithAPrice();

            using var phone = Phone();

            var wrongCode     = new String('a', station.Length);
            var answers       = new[] {
                                    await Check(phone, PayId,        "1", wrongCode),
                                    await Check(phone, "DE*GEF*XX",  "1", Code(Now)),
                                    await Check(phone, PayId,        "1", "short"),
                                    await Check(phone, PayId,        "x", Code(Now)),
                                    await Check(phone, PayId,        "2", Code(Now))
                                };

            foreach (var (response, body) in answers)
            {
                Assert.That(response.StatusCode,  Is.EqualTo(HttpStatusCode.OK));
                Assert.That(body,                 Is.EqualTo("""{"ok":false,"reason":"invalid"}"""));
            }

        }

        #endregion

        #region ACodeLeftLyingHasExpired()

        [Test]
        public async Task ACodeLeftLyingHasExpired()
        {

            await AtTheLocation();
            await WithAPrice();

            using var phone = Phone();

            var (_, body) = await Check(phone, PayId, "1", Code(DateTimeOffset.UtcNow - station.Validity * 5));

            Assert.That(body, Is.EqualTo("""{"ok":false,"reason":"expired"}"""));

        }

        #endregion

        #region NothingIsSoldAtAnEVSEInUse()

        [Test]
        public async Task NothingIsSoldAtAnEVSEInUse()
        {

            await AtTheLocation("Occupied");
            await WithAPrice();

            using var phone = Phone();

            var (_, body) = await Check(phone, PayId, "1", Code(Now));

            Assert.That(body, Is.EqualTo("""{"ok":false,"reason":"occupied"}"""));

        }

        #endregion

        #region NothingIsSoldWithoutAPrice()

        [Test]
        public async Task NothingIsSoldWithoutAPrice()
        {

            await AtTheLocation();

            using var phone = Phone();

            var (_, body) = await Check(phone, PayId, "1", Code(Now));

            Assert.That(body, Is.EqualTo("""{"ok":false,"reason":"noPrice"}"""));

        }

        #endregion

        #region NothingIsSoldAtAStationThatIsNotThere()

        [Test]
        public async Task NothingIsSoldAtAStationThatIsNotThere()
        {

            await WithAPrice();

            using var phone = Phone();

            var offline = new WebPaymentStation(OfflinePayId, NetworkingNode_Id.Parse("cs999"), Secret + "-9", null, null, null);

            var (_, body) = await Check(phone, OfflinePayId, "1", WebPaymentCodesTests.CodeOf(offline, DateTimeOffset.UtcNow));

            Assert.That(body, Is.EqualTo("""{"ok":false,"reason":"offline"}"""));

        }

        #endregion

        #region ASessionNobodyOpenedIsGone()

        [Test]
        public async Task ASessionNobodyOpenedIsGone()
        {

            using var phone = Phone();

            Assert.That(await phone.GetStringAsync("api/sessions/not-a-session"), Is.EqualTo("""{"ok":false,"reason":"gone"}"""));

        }

        #endregion

        #region TooManyQuestionsAreTurnedAway()

        [Test]
        public async Task TooManyQuestionsAreTurnedAway()
        {

            using var phone = Phone();

            for (var i = 0; i < CSMS.WebPaymentChecksPerAddress; i++)
                Assert.That((await Check(phone, "DE*GEF*XX", "1", "nothing")).Body, Does.Contain("invalid"), $"question {i + 1}");

            var (response, body) = await Check(phone, "DE*GEF*XX", "1", "nothing");

            Assert.That(response.StatusCode,                       Is.EqualTo(HttpStatusCode.TooManyRequests));
            Assert.That(response.Headers.RetryAfter?.Delta,        Is.Not.Null);
            Assert.That(JObject.Parse(body).Value<String>("reason"), Is.EqualTo("tooMany"));

        }

        #endregion

        #region APageThatWatchesItsSessionIsNotTurnedAway()

        /// <summary>
        /// The page asks after its session every two seconds while somebody
        /// pays: a minute of that is no guessing, and is answered - while the
        /// questions with a code are counted as before.
        /// </summary>
        [Test]
        public async Task APageThatWatchesItsSessionIsNotTurnedAway()
        {

            await AtTheLocation();
            await WithAPrice();

            using var phone = Phone();

            var session = JObject.Parse((await Check(phone, PayId, "1", Code(Now))).Body).Value<String>("session")!;

            for (var i = 0; i < 30; i++)
            {
                var response = await phone.GetAsync($"api/sessions/{session}");
                Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), $"look {i + 1}");
            }

            for (var i = 1; i < CSMS.WebPaymentChecksPerAddress; i++)
                await Check(phone, "DE*GEF*XX", "1", "nothing");

            Assert.That((await Check(phone, "DE*GEF*XX", "1", "nothing")).Response.StatusCode, Is.EqualTo(HttpStatusCode.TooManyRequests));

        }

        #endregion

        #region ThePaymentPortHasNoAdministration()

        [Test]
        public async Task ThePaymentPortHasNoAdministration()
        {

            using var phone = Phone();

            // No API of the web interface, and no sign-in.
            foreach (var path in new[] { "api/v1/status", "api/v1/configuration", "ext/login", "ext/users" })
            {

                var response  = await phone.GetAsync(path);
                var body      = await response.Content.ReadAsStringAsync();

                // Not found - or a page address, answered with the payment page.
                Assert.That(!response.IsSuccessStatusCode || body.Contains("id=\"pay\""), Is.True, $"{path}: {(Int32) response.StatusCode} {body}");

            }

            var signIn = await phone.PostAsync(SignInPath.TrimStart('/'), LoginBody(CSMS.DefaultAdminUser.ToString(), Password));

            Assert.That(signIn.Headers.Contains("Set-Cookie"), Is.False, "the payment port signed somebody in");

            // Nor the web interface's page, or its bundle.
            Assert.That((await phone.GetAsync("index.html")).StatusCode, Is.EqualTo(HttpStatusCode.NotFound));

        }

        #endregion

        #region ThePageIsServedStrictly()

        [Test]
        public async Task ThePageIsServedStrictly()
        {

            using var phone = Phone();

            var response  = await phone.GetAsync($"p/{Uri.EscapeDataString(PayId)}/1?totp=whatever");
            var page      = await response.Content.ReadAsStringAsync();

            Assert.That(response.StatusCode,                                         Is.EqualTo(HttpStatusCode.OK), page);
            Assert.That(page,                                                        Does.Contain("id=\"pay\""));
            Assert.That(page,                                                        Does.Not.Contain("{{ServerVersion}}"));
            Assert.That(page,                                                        Does.Not.Contain("assets/main."));
            Assert.That(String.Join(" ", response.Headers.GetValues("Content-Security-Policy")),
                                                                                     Does.Contain("default-src 'self'"));
            Assert.That(String.Join(" ", response.Headers.GetValues("Referrer-Policy")),
                                                                                     Is.EqualTo("no-referrer"));

        }

        #endregion

    }


    /// <summary>
    /// Paying on the page with the payment provider of the test bench, and the
    /// charge that buys: start, progress, stop, receipt - and what does not go
    /// through.
    /// </summary>
    public class WebPaymentChargingTests : AWebPaymentTests
    {

        #region Data

        private const String TransactionId = "T-WP-1";

        #endregion

        #region (override) PaymentProvider

        protected override String? PaymentProvider
            => "fake";

        #endregion


        #region (private) The station answers

        /// <summary>
        /// The station takes every payment and every start and stop on;
        /// <paramref name="Start"/> says how it answers a RequestStartTransaction.
        /// </summary>
        private void TheStationGoesAlong(String Start = "Accepted")
        {

            OnCall = (action, payload, n) => action switch {
                         "NotifyWebPaymentStarted"  => [ new JArray(3, "{id}", new JObject()) ],
                         "RequestStartTransaction"  => [ new JArray(3, "{id}", Start == "Accepted"
                                                                                  ? new JObject(new JProperty("status", "Accepted"), new JProperty("transactionId", TransactionId))
                                                                                  : new JObject(new JProperty("status", Start))) ],
                         "RequestStopTransaction"   => [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ],
                         "DataTransfer"             => [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ],
                         _                          => []
                     };

        }

        /// <summary>
        /// The station says how its transaction goes, with the meter in Wh.
        /// </summary>
        private Task TransactionEvent(String   EventType,
                                      Int32    SequenceNumber,
                                      Decimal  MeterWh,
                                      UInt64?  RemoteStartId   = null,
                                      String   TriggerReason   = "RemoteStart")
        {

            var transactionInfo = new JObject(
                                      new JProperty("transactionId",  TransactionId),
                                      new JProperty("chargingState",  EventType == "Ended" ? "Idle" : "Charging")
                                  );

            if (RemoteStartId.HasValue)
                transactionInfo.Add("remoteStartId", RemoteStartId.Value);

            if (EventType == "Ended")
                transactionInfo.Add("stoppedReason", "Remote");

            return SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "TransactionEvent", new JObject(
                                     new JProperty("eventType",        EventType),
                                     new JProperty("timestamp",        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                     new JProperty("triggerReason",    TriggerReason),
                                     new JProperty("seqNo",            SequenceNumber),
                                     new JProperty("transactionInfo",  transactionInfo),
                                     new JProperty("evse",             new JObject(new JProperty("id", 1), new JProperty("connectorId", 1))),
                                     new JProperty("meterValue",       new JArray(new JObject(
                                         new JProperty("timestamp",     DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                         new JProperty("sampledValue",  new JArray(new JObject(
                                             new JProperty("value",          MeterWh),
                                             new JProperty("measurand",      "Energy.Active.Import.Register"),
                                             new JProperty("unitOfMeasure",  new JObject(new JProperty("unit", "Wh")))
                                         )))
                                     )))
                                 )));

        }

        /// <summary>
        /// The CALLs of a kind the station got.
        /// </summary>
        private JObject[] CallsOf(String Action)

            => Calls.Where (call => call[2]?.Value<String>() == Action).
                     Select(call => (JObject) call[3]!).
                     ToArray();

        #endregion

        #region (private) The phone

        private static async Task<JObject> Post(HttpClient Phone, String Path, JObject? Body = null)
        {

            var response = await Phone.PostAsync(Path, new StringContent((Body ?? new JObject()).ToString(), Encoding.UTF8, "application/json"));

            return Parse(await response.Content.ReadAsStringAsync());

        }

        private static async Task<JObject> Get(HttpClient Phone, String Path)

            => Parse(await Phone.GetStringAsync(Path));

        /// <summary>
        /// Amounts as the CSMS wrote them, not as the nearest double.
        /// </summary>
        private static JObject Parse(String JSON)
        {

            using var reader = new Newtonsoft.Json.JsonTextReader(new StringReader(JSON)) {
                                   FloatParseHandling  = Newtonsoft.Json.FloatParseHandling.Decimal,
                                   DateParseHandling   = Newtonsoft.Json.DateParseHandling.None
                               };

            return JObject.Load(reader);

        }

        /// <summary>
        /// A phone that scanned the code and opened the page: its session.
        /// </summary>
        private async Task<String> Opened(HttpClient Phone)
        {

            var (_, body) = await Check(Phone, PayId, "1", Code(Now));
            var view      = JObject.Parse(body);

            Assert.That(view.Value<Boolean>("ok"), Is.True, body);
            Assert.That(view["payment"]?.Value<Boolean>("available"), Is.True, body);

            return view.Value<String>("session")!;

        }

        /// <summary>
        /// Wait until the session stands as said.
        /// </summary>
        private async Task<JObject> Until(HttpClient Phone, String Session, String State)
        {

            JObject? view = null;

            await StationsAtLocations.Until(() => {
                                                view = Get(Phone, $"api/sessions/{Session}").GetAwaiter().GetResult();
                                                return view.Value<String>("state") == State;
                                            },
                                            $"the session never stood '{State}'");

            return view!;

        }

        private FakeWebPaymentProvider Provider
            => (FakeWebPaymentProvider) CSMS.WebPaymentProvider!;

        #endregion


        #region PaidStartedChargedStoppedAndSettled()

        [Test]
        public async Task PaidStartedChargedStoppedAndSettled()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong();

            using var phone   = Phone();
            var session       = await Opened(phone);

            // Pay: the code is used up, the station told to keep the EVSE, and
            // the phone sent to the provider.
            var paid = await Post(phone, $"api/sessions/{session}/pay");

            Assert.That(paid.Value<Boolean>("ok"),     Is.True, paid.ToString());
            Assert.That(paid.Value<String>("state"),   Is.EqualTo("paying"));
            Assert.That(paid.Value<String>("redirect"), Does.StartWith("/fakepsp/"));

            var key       = paid.Value<String>("key")!;
            var payment   = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            Assert.That(key, Has.Length.GreaterThanOrEqualTo(40));

            var notified  = CallsOf("NotifyWebPaymentStarted");
            Assert.That(notified,                              Has.Length.EqualTo(1));
            Assert.That(notified[0].Value<Int32>("evseId"),    Is.EqualTo(1));

            Assert.That(Provider.Get(payment)?.Amount,         Is.EqualTo(50m));

            // The provider says yes: the station is asked to start, with a
            // token of this session and the amount held as its limit.
            var accepted = await Post(phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "accept")));
            Assert.That(accepted.Value<Boolean>("ok"), Is.True, accepted.ToString());

            var start = CallsOf("RequestStartTransaction").Single();

            Assert.That(start.Value<Int32>("evseId"),                              Is.EqualTo(1));
            Assert.That(start["idToken"]?.Value<String>("type"),                   Is.EqualTo("Central"));
            Assert.That(start["transactionLimit"]?.Value<Decimal>("maxCost") ??
                        start["transactionLimits"]?.Value<Decimal>("maxCost"),     Is.EqualTo(50m), start.ToString());

            var remoteStartId = start.Value<UInt64>("remoteStartId");

            // The token is good at that station, and only there.
            Assert.That(CSMS.IsWebPaymentToken("cs001", start["idToken"]!.Value<String>("idToken")!), Is.True);
            Assert.That(CSMS.IsWebPaymentToken("cs002", start["idToken"]!.Value<String>("idToken")!), Is.False);

            // The station says it started, and how far it got.
            await TransactionEvent("Started", 0, 1_000, remoteStartId);
            await Until(phone, session, "charging");

            await TransactionEvent("Updated", 1, 11_000, TriggerReason: "MeterValuePeriodic");
            await StationsAtLocations.Until(() => Get(phone, $"api/sessions/{session}").GetAwaiter().GetResult()["charging"]?.Value<Decimal>("energyKWh") == 10m,
                                            "the energy never got to 10 kWh");

            var charging = await Get(phone, $"api/sessions/{session}");
            Assert.That(charging["charging"]?.Value<Boolean>("canStop"),  Is.True);
            Assert.That(charging["charging"]?.Value<Decimal>("costSoFar"),  Is.EqualTo(4.9m));

            // Only whoever paid may stop it.
            using (var stranger = Phone())
                Assert.That((await Post(stranger, $"api/sessions/{session}/stop", new JObject(new JProperty("key", "not-the-key"))))
                                .Value<String>("reason"), Is.EqualTo("notYours"));

            Assert.That(CallsOf("RequestStopTransaction"), Is.Empty);

            var stopping = await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));
            Assert.That(stopping.Value<String>("state"), Is.EqualTo("stopping"), stopping.ToString());
            Assert.That(CallsOf("RequestStopTransaction").Single().Value<String>("transactionId"), Is.EqualTo(TransactionId));

            // The station says it ended: what it cost is taken, the rest let go of.
            await TransactionEvent("Ended", 2, 21_000, TriggerReason: "RemoteStop");
            var ended = await Until(phone, session, "ended");

            Assert.That(ended["receipt"]?.Value<Decimal>("energyKWh"),  Is.EqualTo(20m));
            Assert.That(ended["receipt"]?.Value<Decimal>("cost"),       Is.EqualTo(9.8m));
            Assert.That(ended["receipt"]?.Value<Decimal>("captured"),   Is.EqualTo(9.8m));
            Assert.That(ended["receipt"]?.Value<String>("tariffId"),    Is.EqualTo(TariffId));

            await StationsAtLocations.Until(() => Provider.Get(payment)?.State == "captured", "the money was never taken");
            Assert.That(Provider.Get(payment)?.Captured, Is.EqualTo(9.8m));

            var receipt = await Get(phone, $"api/sessions/{session}/receipt");
            Assert.That(receipt["receipt"]?.Value<Decimal>("cost"), Is.EqualTo(9.8m));

            // And the station's token is good for nothing now.
            Assert.That(CSMS.IsWebPaymentToken("cs001", start["idToken"]!.Value<String>("idToken")!), Is.False);

        }

        #endregion

        #region TheCookieMayStopItToo()

        [Test]
        public async Task TheCookieMayStopItToo()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong();

            // A phone that keeps its cookies, as a browser does.
            var cookies = new CookieContainer();
            using var phone = new HttpClient(new HttpClientHandler { CookieContainer = cookies, UseCookies = true }) {
                                  BaseAddress = new Uri($"http://127.0.0.1:{CSMS.WebPaymentPort!.Value.ToUInt16()}/")
                              };

            var session  = await Opened(phone);
            var paid     = await Post(phone, $"api/sessions/{session}/pay");
            var payment  = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            var cookie   = cookies.GetCookies(phone.BaseAddress!).Single(c => c.Name == $"wp_{session}");
            Assert.That(cookie.HttpOnly,     Is.True);
            Assert.That(cookie.Value,        Is.EqualTo(paid.Value<String>("key")));

            await Post(phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "accept")));
            await TransactionEvent("Started", 0, 0, CallsOf("RequestStartTransaction").Single().Value<UInt64>("remoteStartId"));
            await Until(phone, session, "charging");

            // No key in the body: the cookie says who paid.
            var stopping = await Post(phone, $"api/sessions/{session}/stop");
            Assert.That(stopping.Value<String>("state"), Is.EqualTo("stopping"), stopping.ToString());

        }

        #endregion

        #region ADeclinedPaymentStartsNothing()

        [Test]
        public async Task ADeclinedPaymentStartsNothing()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong();

            using var phone   = Phone();
            var session       = await Opened(phone);
            var paid          = await Post(phone, $"api/sessions/{session}/pay");
            var payment       = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            await Post(phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "decline")));

            var failed = await Until(phone, session, "failed");

            Assert.That(failed.Value<String>("failure"),        Is.EqualTo("declined"));
            Assert.That(CallsOf("RequestStartTransaction"),     Is.Empty);
            Assert.That(Provider.Get(payment)?.State,           Is.EqualTo("declined").Or.EqualTo("cancelled"));

            // The station was told to give the EVSE free.
            await StationsAtLocations.Until(() => CallsOf("DataTransfer").Any(call => call.Value<String>("messageId") == "NotifyWebPaymentFailed"),
                                            "the station was never told the payment failed");

            // And somebody else may pay there now.
            using var next = Phone();
            Assert.That((await Check(next, PayId, "1", Code(Now))).Body, Does.Contain("\"ok\":true"));

        }

        #endregion

        #region AStationThatWillNotStartCostsNothing()

        [Test]
        public async Task AStationThatWillNotStartCostsNothing()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong(Start: "Rejected");

            using var phone   = Phone();
            var session       = await Opened(phone);
            var paid          = await Post(phone, $"api/sessions/{session}/pay");
            var payment       = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            await Post(phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "accept")));

            var failed = await Until(phone, session, "failed");

            Assert.That(failed.Value<String>("failure"),  Is.EqualTo("refused"));
            Assert.That(Provider.Get(payment)?.State,     Is.EqualTo("cancelled"));

        }

        #endregion

        #region AnOfflineStationIsNotPaidFor()

        [Test]
        public async Task AnOfflineStationIsNotPaidFor()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong();

            using var phone   = Phone();
            var session       = await Opened(phone);

            await DisconnectTheStation();
            await StationsAtLocations.Until(() => !CSMS.IsConnected("cs001"), "the station never counted as gone");

            var paid = await Post(phone, $"api/sessions/{session}/pay");

            Assert.That(paid.Value<String>("reason"),   Is.EqualTo("offline"), paid.ToString());
            Assert.That(Provider.Payments,              Is.Empty, "money was held for a station that cannot start");

        }

        #endregion

        #region ACodePaysOnceAndAnEVSEOnce()

        [Test]
        public async Task ACodePaysOnceAndAnEVSEOnce()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong();

            // Two phones, one photograph of the QR code.
            using var first    = Phone();
            using var second   = Phone();
            var code           = Code(Now);

            var firstSession   = JObject.Parse((await Check(first,  PayId, "1", code)).Body).Value<String>("session")!;
            var secondSession  = JObject.Parse((await Check(second, PayId, "1", code)).Body).Value<String>("session")!;

            var paid = await Post(first, $"api/sessions/{firstSession}/pay");
            Assert.That(paid.Value<String>("state"), Is.EqualTo("paying"));

            // While the first one pays, the EVSE is nobody else's.
            Assert.That((await Post(second, $"api/sessions/{secondSession}/pay")).Value<String>("reason"), Is.EqualTo("busy"));

            // Declined: the EVSE is free again, but the code is spent.
            await Post(first, $"api/psp/fake/{paid.Value<String>("redirect")!["/fakepsp/".Length..]}", new JObject(new JProperty("decision", "decline")));
            await Until(first, firstSession, "failed");

            Assert.That((await Post(second, $"api/sessions/{secondSession}/pay")).Value<String>("reason"), Is.EqualTo("used"));

        }

        #endregion

        #region AChargeOutlivesARestart()

        [Test]
        public async Task AChargeOutlivesARestart()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong();

            String session, key;

            using (var phone = Phone())
            {

                session      = await Opened(phone);
                var paid     = await Post(phone, $"api/sessions/{session}/pay");
                key          = paid.Value<String>("key")!;

                await Post(phone, $"api/psp/fake/{paid.Value<String>("redirect")!["/fakepsp/".Length..]}", new JObject(new JProperty("decision", "accept")));
                await TransactionEvent("Started", 0, 5_000, CallsOf("RequestStartTransaction").Single().Value<UInt64>("remoteStartId"));
                await Until(phone, session, "charging");

            }

            var file = Path.Combine(Directory, CSMS.WebPaymentsDirectoryName, CSMS.WebPaymentSessionsFileName);
            Assert.That(File.Exists(file), Is.True);
            Assert.That(File.ReadAllText(file), Does.Not.Contain(key), "the key itself was written down");

            await DisconnectTheStation();
            await CSMS.Stop();

            var again = await TestPorts.StartedOnFreshPorts(() => TestCSMSs.New(Directory, Configuration, Clock));

            try
            {

                using var phone = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{again.WebPaymentPort!.Value.ToUInt16()}/") };

                // The charge is still there, and so is the right to stop it.
                var view = await Get(phone, $"api/sessions/{session}");
                Assert.That(view.Value<String>("state"),                    Is.EqualTo("charging"), view.ToString());
                Assert.That(view["charging"]?.Value<Boolean>("canStop"),    Is.True);

                // The station is not back yet: stopping says so, and to whom it is not.
                Assert.That((await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", "wrong"))))
                                .Value<String>("reason"), Is.EqualTo("notYours"));
                Assert.That((await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key))))
                                .Value<String>("reason"), Is.EqualTo("offline"));

                // The station comes back, and says the transaction ended.
                Assert.That(again.WebSocketLogins.TrySetPasswordAuthentication(User_Id.Parse("cs001"), "a-password-long-enough-for-ocpp-2", null, null, out var error), Is.True, error);

                using var station = new ClientWebSocket();
                station.Options.AddSubProtocol("ocpp2.1");
                station.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("cs001:a-password-long-enough-for-ocpp-2")));

                await station.ConnectAsync(new Uri($"ws://127.0.0.1:{again.OCPPServerSettings.TCPPort}"), CancellationToken.None);
                await StationsAtLocations.Until(() => again.IsConnected("cs001"), "the station never came back");

                var ended = new JArray(2, Guid.NewGuid().ToString(), "TransactionEvent", new JObject(
                                new JProperty("eventType",        "Ended"),
                                new JProperty("timestamp",        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                new JProperty("triggerReason",    "StopAuthorized"),
                                new JProperty("seqNo",            1),
                                new JProperty("transactionInfo",  new JObject(
                                                                      new JProperty("transactionId",  TransactionId),
                                                                      new JProperty("stoppedReason",  "Local")
                                                                  )),
                                new JProperty("meterValue",       new JArray(new JObject(
                                    new JProperty("timestamp",     DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                    new JProperty("sampledValue",  new JArray(new JObject(
                                        new JProperty("value",          15_000),
                                        new JProperty("measurand",      "Energy.Active.Import.Register")
                                    )))
                                )))
                            ));

                await station.SendAsync(Encoding.UTF8.GetBytes(ended.ToString(Newtonsoft.Json.Formatting.None)), WebSocketMessageType.Text, true, CancellationToken.None);

                await StationsAtLocations.Until(() => Get(phone, $"api/sessions/{session}").GetAwaiter().GetResult().Value<String>("state") == "ended",
                                                "the charge never ended after the restart");

                var receipt = (await Get(phone, $"api/sessions/{session}/receipt"))["receipt"]!;
                Assert.That(receipt.Value<Decimal>("energyKWh"),  Is.EqualTo(10m));
                Assert.That(receipt.Value<Decimal>("cost"),       Is.EqualTo(4.9m));

                try { station.Abort(); } catch { }

            }
            finally
            {
                await again.DisposeAsync();
            }

        }

        #endregion

        #region ThePaymentPagesOfTheFakeAreOnlyThereWithIt()

        [Test]
        public async Task ThePaymentPagesOfTheFakeAreThere()
        {

            using var phone = Phone();

            // A payment nobody made.
            Assert.That((await Get(phone, "api/psp/fake/nothing")).Value<String>("reason"), Is.EqualTo("gone"));

            // And the page for it is the payment page.
            Assert.That(await phone.GetStringAsync("fakepsp/nothing"), Does.Contain("id=\"pay\""));

        }

        #endregion

    }


    /// <summary>
    /// A payment provider that never answers: the CSMS gives up when the time
    /// is up, lets go of the hold and gives the EVSE free.
    /// </summary>
    public class WebPaymentTimeoutTests : AWebPaymentTests
    {

        private readonly TestClock clock = new (DateTimeOffset.UtcNow);

        protected override TimeProvider? Clock
            => clock;

        protected override String? PaymentProvider
            => "fake";

        [Test]
        public async Task APaymentNobodyAnswersRunsOut()
        {

            await AtTheLocation();
            await WithAPrice();

            OnCall = (action, payload, n) => action switch {
                         "NotifyWebPaymentStarted"  => [ new JArray(3, "{id}", new JObject()) ],
                         "DataTransfer"             => [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ],
                         _                          => []
                     };

            using var phone = Phone();

            var session  = JObject.Parse((await Check(phone, PayId, "1", Code(Now))).Body).Value<String>("session")!;
            var paid     = JObject.Parse(await (await phone.PostAsync($"api/sessions/{session}/pay", new StringContent("{}", Encoding.UTF8, "application/json"))).Content.ReadAsStringAsync());

            Assert.That(paid.Value<String>("state"), Is.EqualTo("paying"), paid.ToString());

            // Nobody answers, for longer than the provider is given.
            clock.Advance(CSMS.WebPayments.Timeout + TimeSpan.FromSeconds(1));

            await StationsAtLocations.Until(() => JObject.Parse(phone.GetStringAsync($"api/sessions/{session}").GetAwaiter().GetResult()).Value<String>("failure") == "timeout",
                                            "the payment never ran out");

            var payment = paid.Value<String>("redirect")!["/fakepsp/".Length..];
            Assert.That(((FakeWebPaymentProvider) CSMS.WebPaymentProvider!).Get(payment)?.State, Is.EqualTo("cancelled"));

            await StationsAtLocations.Until(() => Calls.Any(call => call[2]?.Value<String>() == "DataTransfer" &&
                                                                    call[3]?.Value<String>("messageId") == "NotifyWebPaymentFailed"),
                                            "the station was never told the payment failed");

        }

    }

}
