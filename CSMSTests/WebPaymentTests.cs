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
    /// The web payment server of a CSMS, with a charging station connected
    /// to it: what a phone that scanned the station's QR code is told.
    /// </summary>
    public class WebPaymentServerTests : AConnectedStationTests
    {

        #region Data

        private const String  PayId         = "DE*GEF*S1";
        private const String  OfflinePayId  = "DE*GEF*S9";
        private const String  Secret        = "a-shared-secret-of-the-station";
        private const String  TariffId      = "ADHOC";

        private static readonly WebPaymentStation  station  = new (PayId, NetworkingNode_Id.Parse("cs001"), Secret, null, null, null);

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

        #endregion


        #region (private) The station, its location and its price

        private Task StatusNotification(Int32 EVSEId, String Status)

            => SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                                 new JProperty("timestamp",        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                 new JProperty("connectorStatus",  Status),
                                 new JProperty("evseId",           EVSEId),
                                 new JProperty("connectorId",      1)
                             )));

        /// <summary>
        /// The station at its location, its EVSE 1 standing as said.
        /// </summary>
        private async Task AtTheLocation(String Status = "Available")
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
        private async Task WithAPrice()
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

        private HttpClient Phone()

            => new () {
                   BaseAddress = new Uri($"http://127.0.0.1:{CSMS.WebPaymentPort!.Value.ToUInt16()}/")
               };

        private static String Code(DateTimeOffset At)
            => WebPaymentCodesTests.CodeOf(station, At);

        private async Task<(HttpResponseMessage Response, String Body)> Check(HttpClient  Phone,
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


        #region AGoodCodeShowsTheChargingPointAndItsPrice()

        [Test]
        public async Task AGoodCodeShowsTheChargingPointAndItsPrice()
        {

            await AtTheLocation();
            await WithAPrice();

            using var phone = Phone();

            var (response, body) = await Check(phone, PayId, "1", Code(DateTimeOffset.UtcNow));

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
                                    await Check(phone, "DE*GEF*XX",  "1", Code(DateTimeOffset.UtcNow)),
                                    await Check(phone, PayId,        "1", "short"),
                                    await Check(phone, PayId,        "x", Code(DateTimeOffset.UtcNow)),
                                    await Check(phone, PayId,        "2", Code(DateTimeOffset.UtcNow))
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

            var (_, body) = await Check(phone, PayId, "1", Code(DateTimeOffset.UtcNow));

            Assert.That(body, Is.EqualTo("""{"ok":false,"reason":"occupied"}"""));

        }

        #endregion

        #region NothingIsSoldWithoutAPrice()

        [Test]
        public async Task NothingIsSoldWithoutAPrice()
        {

            await AtTheLocation();

            using var phone = Phone();

            var (_, body) = await Check(phone, PayId, "1", Code(DateTimeOffset.UtcNow));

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

}
