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

using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node;

using cloud.charging.open.CSMS.Configuration;
using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.WebPayments;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// Why the web payment page cannot sell a charge here, in the words the
    /// page translates.
    /// </summary>
    /// <remarks>
    /// A fixed list, so that the page has a sentence for every one of them,
    /// and nothing a server says in passing ends up in front of a driver.
    /// "invalid" also stands for a station this CSMS does not know, and for an
    /// EVSE the station never spoke of: which stations exist is nothing the
    /// street is told.
    /// </remarks>
    public static class WebPaymentReasons
    {

        /// <summary>The code was good, a while ago: scan again.</summary>
        public const String  Expired     = "expired";

        /// <summary>No code of this station, or no such station or EVSE.</summary>
        public const String  Invalid     = "invalid";

        /// <summary>Somebody is charging there.</summary>
        public const String  Occupied    = "occupied";

        /// <summary>The EVSE is out of order or out of service.</summary>
        public const String  OutOfOrder  = "outOfOrder";

        /// <summary>The station cannot be reached from here.</summary>
        public const String  Offline     = "offline";

        /// <summary>The EVSE is held for somebody.</summary>
        public const String  Reserved    = "reserved";

        /// <summary>There is no ad hoc price for it: no price, no sale.</summary>
        public const String  NoPrice     = "noPrice";

        /// <summary>Asked too often from one place: wait a moment.</summary>
        public const String  TooMany     = "tooMany";

        /// <summary>The page was opened too long ago: scan again.</summary>
        public const String  Gone        = "gone";

        /// <summary>Somebody else is paying for a charge there right now.</summary>
        public const String  Busy        = "busy";

        /// <summary>This code was already paid with: scan again.</summary>
        public const String  Used        = "used";

        /// <summary>Paying is not possible here: no payment provider, or a station that cannot be started this way.</summary>
        public const String  NoPayment   = "noPayment";

        /// <summary>Only whoever paid may stop the charge.</summary>
        public const String  NotYours    = "notYours";

        /// <summary>Not in the state it is in: nothing to stop, or already paid.</summary>
        public const String  NotNow      = "notNow";

    }


    /// <summary>
    /// What the web payment page is answered.
    /// </summary>
    /// <param name="Ok">Whether a charge could be sold here now.</param>
    /// <param name="Reason">Why not, one of <see cref="WebPaymentReasons"/>.</param>
    /// <param name="JSON">The answer as the page reads it.</param>
    /// <param name="RetryAfter">How long to wait, where it was asked too often.</param>
    public sealed record WebPaymentAnswer(Boolean    Ok,
                                          String?    Reason,
                                          JObject    JSON,
                                          TimeSpan?  RetryAfter   = null)
    {

        public static WebPaymentAnswer Refused(String Reason, TimeSpan? RetryAfter = null)

            => new (false,
                    Reason,
                    new JObject(
                        new JProperty("ok",      false),
                        new JProperty("reason",  Reason)
                    ),
                    RetryAfter);

    }


    /// <summary>
    /// The page somebody without a card or a contract pays at: the other end
    /// of the QR code a charging station shows. Its server - see
    /// <see cref="WebPaymentHTTPAPI"/> - and what it asks of this CSMS.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Phase 1 of docs/WebPayment-Concept.md in CSMSCLI.</b> The code out of
    /// the URL is checked first; then whether the station is connected, how its
    /// EVSE stands, and what the ad hoc price is. The answer is either a reason
    /// it does not work or the charging point with its price. Nothing is paid
    /// and nothing is started yet.
    /// </para>
    /// <para>
    /// <b>The order of the checks</b> is the order of what may be said to
    /// whom. Too many questions from one place are turned away before anything
    /// is looked up. A station by its public name, and a code it is showing,
    /// come before anything about the station is said: until then the asker has
    /// shown nothing a passer-by could not type, and is told "invalid" whether
    /// the station exists or not.
    /// </para>
    /// <para>
    /// <b>A session per page opened.</b> A good code opens a session of a
    /// quarter of an hour, with an id nobody can guess, which the page puts in
    /// its address instead of the code: it can be reloaded, and a screenshot of
    /// its address shows no code. In phase 2 it is what is paid for.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// What the port of the web payment server is called where it cannot be
        /// had.
        /// </summary>
        public static readonly NodePort  WebPaymentServerPort         = new ("The web payment server");

        /// <summary>
        /// How long a session the page opened stands.
        /// </summary>
        public static readonly TimeSpan  WebPaymentSessionLifetime    = TimeSpan.FromMinutes(15);

        /// <summary>
        /// The most sessions kept at once; the oldest go first.
        /// </summary>
        public const           Int32     MaxWebPaymentSessions        = 10_000;

        /// <summary>
        /// How many questions one place may ask in a minute.
        /// </summary>
        public const           Int32     WebPaymentChecksPerAddress   = 20;

        /// <summary>
        /// How many questions one station may be asked about in a minute.
        /// </summary>
        public const           Int32     WebPaymentChecksPerStation   = 300;

        /// <summary>
        /// How often one place may look at sessions it has in a minute: the
        /// page asks every two seconds while somebody pays, and a session id
        /// is nothing to guess - so more than codes, and still a limit.
        /// </summary>
        public const           Int32     WebPaymentViewsPerAddress    = 120;

        /// <summary>
        /// How each EVSE of each station stands, as it last said - for the
        /// payment page, whichever version of OCPI keeps the station or none.
        /// </summary>
        private readonly ConcurrentDictionary<(String Station, UInt16 EVSE), StatusType>  evseStatuses     = new ();

        /// <summary>
        /// The sessions the payment page opened, by their ids.
        /// </summary>
        private readonly ConcurrentDictionary<String, WebPaymentSession>                  paySessions      = new (StringComparer.Ordinal);

        private          WebPaymentsConfiguration                                         webPayments      = new ();
        private          HTTPServer?                                                      webPaymentServer;
        private          Boolean                                                          webPaymentStarted;

        /// <summary>
        /// What every change of a payment session is made under, and its
        /// writing to disk.
        /// </summary>
        private readonly Object                                                           payLock          = new ();

        /// <summary>
        /// The codes that were paid with, until they could not be used any
        /// more anyway.
        /// </summary>
        private readonly ConcurrentDictionary<String, DateTimeOffset>                     usedCodes        = new (StringComparer.Ordinal);

        private          WebPaymentStore?                                                 payStore;
        private          IWebPaymentProvider?                                             payProvider;
        private          ITimer?                                                          paySweep;

        private readonly InMemoryTokenBucketRateLimiter                                   checksPerAddress = new (WebPaymentChecksPerAddress, TimeSpan.FromMinutes(1));
        private readonly InMemoryTokenBucketRateLimiter                                   checksPerStation = new (WebPaymentChecksPerStation, TimeSpan.FromMinutes(1));
        private readonly InMemoryTokenBucketRateLimiter                                   viewsPerAddress  = new (WebPaymentViewsPerAddress,  TimeSpan.FromMinutes(1));

        #endregion

        #region Properties

        /// <summary>
        /// The "webPayments" section of the configuration file, as it was read
        /// at the start.
        /// </summary>
        public WebPaymentsConfiguration  WebPayments
            => webPayments;

        /// <summary>
        /// Whether the web payment server is there at all.
        /// </summary>
        public Boolean                   WebPaymentsEnabled
            => webPaymentServer is not null;

        /// <summary>
        /// The JSON API of the web payment server, where there is one.
        /// </summary>
        public WebPaymentHTTPAPI?        WebPaymentAPI     { get; private set; }

        /// <summary>
        /// The port the web payment server listens on, where there is one.
        /// </summary>
        public IPPort?                   WebPaymentPort    { get; private set; }

        /// <summary>
        /// Where the web payment server listens, where there is one - not
        /// where a phone reaches it, which is <c>publicBaseURL</c>.
        /// </summary>
        public URL?                      WebPaymentURL     { get; private set; }

        /// <summary>
        /// Who takes the money, where anybody does.
        /// </summary>
        public IWebPaymentProvider?      WebPaymentProvider
            => payProvider;

        #endregion


        #region (private) BuildWebPayments(Configuration)

        /// <summary>
        /// The web payment server, built and not started - where the file
        /// switches it on.
        /// </summary>
        /// <remarks>
        /// Last in the constructor, because nothing after it can fail: a server
        /// ticks from when it is built until it is let go of, and a constructor
        /// that throws afterwards hands nobody anything to let go of.
        /// </remarks>
        private void BuildWebPayments(WebPaymentsConfiguration? Configuration)
        {

            webPayments = Configuration ?? new WebPaymentsConfiguration();

            if (webPayments.Enabled != true)
                return;

            var address  = webPayments.Address ?? ListenAddress;
            var port     = webPayments.Port    ?? WebPaymentsConfiguration.DefaultPort;

            // Its own port and nobody else's: the point of it being its own
            // server is that it is somewhere else.
            if (port == HTTPPort)
                throw new InvalidOperationException($"'{ConfigFile.Path}': '{WebPaymentsConfiguration.SectionName}.port' {port} is the web interface's. " +
                                                    "The payment page is a server of its own so that it is somewhere else: give it another port.");

            if (OCPPServerEnabled && OCPPServerSettings.TCPPort == port)
                throw new InvalidOperationException($"'{ConfigFile.Path}': '{WebPaymentsConfiguration.SectionName}.port' {port} is the charging stations'. " +
                                                    "Give the payment page another port.");

            if (webPayments.StationsOrNone.Count == 0)
                Log.Warning($"The web payment server names no stations ('{WebPaymentsConfiguration.SectionName}.stations' in '{ConfigFile.Path}'): every code it is shown is one it does not know.", "webpayment", "config");

            payProvider  = webPayments.PaymentProvider == WebPaymentsConfiguration.FakeProvider
                               ? new FakeWebPaymentProvider()
                               : null;

            if (payProvider is FakeWebPaymentProvider)
                Log.Warning("The web payment page pretends to take money: its payment provider is 'fake', which asks whoever pays whether it went through. " +
                            "For the test bench only - never for a station on the street.", "webpayment", "config");

            payStore     = new WebPaymentStore(Path.Combine(Path.GetDirectoryName(ConfigFile.Path) ?? ".", WebPaymentsDirectoryName, WebPaymentSessionsFileName));
            payStore.OnProblem += problem => Log.Warning(problem, "webpayment", "store");

            foreach (var kept in payStore.Load())
                paySessions[kept.Id] = kept;

            BuildWebPaymentTransactions();
            BuildDefaultTariffs();
            BuildTransactionTariffs();
            BuildEVTalerPage();

            var server = new HTTPServer(
                             IPAddress:       address,
                             TCPPort:         port,
                             HTTPServerName:  $"OpenChargingCloud CSMS Web Payments v{Version}",
                             DNSClient:       this.DNSClient
                         );

            webPaymentServer  = server;
            WebPaymentPort    = port;
            WebPaymentURL     = URL.Parse($"http://{address}:{port}/");

            WebPaymentAPI     = new WebPaymentHTTPAPI(server, this, Log);

            server.OnHTTPRequest += (_, request, _) => {
                Log.Debug($"{request.HTTPMethod} {WebPaymentHTTPAPI.WithoutCode(request.Path.ToString())} from {request.RemoteSocket}", "webpayment", "http");
                return Task.CompletedTask;
            };

            Log.Info($"The web payment page is set up on {WebPaymentURL} for {webPayments.StationsOrNone.Count} station(s)" +
                     (webPayments.PublicBaseURL is URL publicURL ? $", reached at {publicURL}." : "."),
                     "webpayment", "config");

        }

        #endregion

        #region (private) StartWebPayments() / StopWebPayments() / LetGoOfWebPayments()

        /// <summary>
        /// Open the web payment server's port, where there is one; said as the
        /// node's own is where it cannot be had.
        /// </summary>
        private async Task StartWebPayments()
        {

            if (webPaymentServer is null || webPaymentStarted)
                return;

            try
            {
                await webPaymentServer.Start();
            }
            catch (SocketException problem)
            {
                throw new PortUnavailableException(WebPaymentPort!.Value, problem, WebPaymentServerPort);
            }

            webPaymentStarted = true;

            paySweep ??= TimeProvider.CreateTimer(_ => SweepWebPayments(), null, WebPaymentSweepPeriod, WebPaymentSweepPeriod);

            Log.Notice($"The web payment page listens on {WebPaymentURL}.", "webpayment", "http");

        }

        /// <summary>
        /// Close the web payment server's port again.
        /// </summary>
        private async Task StopWebPayments()
        {

            if (webPaymentServer is null || !webPaymentStarted)
                return;

            webPaymentStarted = false;

            if (paySweep is not null)
            {
                await paySweep.DisposeAsync();
                paySweep = null;
            }

            await webPaymentServer.Stop();

        }

        /// <summary>
        /// Let go of the web payment server for good: its timer and its Warden.
        /// </summary>
        private async Task LetGoOfWebPayments()
        {

            if (webPaymentServer is null)
                return;

            var server        = webPaymentServer;
            webPaymentServer  = null;

            LetGoOfEVTalerPage();

            await server.DisposeAsync();

        }

        #endregion


        #region (private) RememberEVSEStatus(Station, EVSEId, Status)

        /// <summary>
        /// How an EVSE of a station stands now, as it said.
        /// </summary>
        private void RememberEVSEStatus(NetworkingNode_Id  Station,
                                        UInt16             EVSEId,
                                        StatusType         Status)
        {
            evseStatuses[(Station.ToString(), EVSEId)] = Status;
            GiveDefaultTariffLater(Station, EVSEId);
        }

        #endregion

        #region CheckWebPayment(PayId, EVSEId, Code, Caller)

        /// <summary>
        /// Somebody scanned a QR code and opened the page: whether a charge can
        /// be sold at that EVSE now, and at what price - or why not.
        /// </summary>
        /// <param name="PayId">The station's public name, out of the URL.</param>
        /// <param name="EVSEId">The EVSE, out of the URL.</param>
        /// <param name="Code">The one-time password, out of the URL.</param>
        /// <param name="Caller">Who asks: the client's address, as a key of the rate limit.</param>
        public WebPaymentAnswer CheckWebPayment(String?  PayId,
                                                String?  EVSEId,
                                                String?  Code,
                                                String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (checksPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter);

            var station = webPayments.StationsOrNone.FirstOrDefault(candidate => String.Equals(candidate.PayId, PayId?.Trim(), StringComparison.OrdinalIgnoreCase));

            if (station is null || !UInt16.TryParse(EVSEId?.Trim(), out var evseId) || evseId == 0)
                return WebPaymentAnswer.Refused(WebPaymentReasons.Invalid);

            if (checksPerStation.TryAcquire(station.PayId.ToUpperInvariant(), now) is { Allowed: false } tooOftenHere)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOftenHere.RetryAfter);

            switch (WebPaymentCodes.Check(station, Code, now))
            {

                case CodeVerdict.Expired:
                    return WebPaymentAnswer.Refused(WebPaymentReasons.Expired);

                case CodeVerdict.Invalid:
                    Log.Info($"A web payment code for the EVSE {evseId} of {station} was turned away: it is not one the station is showing.", "webpayment");
                    return WebPaymentAnswer.Refused(WebPaymentReasons.Invalid);

            }

            if (WhyNotSoldAt(station, evseId, now, out var view) is String reason)
                return WebPaymentAnswer.Refused(reason);

            var session = OpenWebPaymentSession(station, evseId, Code!.Trim(), now);

            Log.Info($"The payment page was opened for the EVSE {evseId} of {station}.", "webpayment");

            return Sold(session, view!);

        }

        #endregion

        #region WebPaymentSessionOf(Id, Caller)

        /// <summary>
        /// The page reloaded: the session it opened, as things stand now.
        /// </summary>
        /// <param name="Id">The session's id, out of the page's address.</param>
        /// <param name="Caller">Who asks: the client's address, as a key of the rate limit.</param>
        public WebPaymentAnswer WebPaymentSessionOf(String?  Id,
                                                    String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (viewsPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter);

            // Paid for with EV Taler: what it bought, for as long as it is kept.
            if (!String.IsNullOrEmpty(Id) && EVTalerPageView(Id, now) is WebPaymentAnswer evTaler)
                return evTaler;

            if (String.IsNullOrEmpty(Id)                         ||
                !paySessions.TryGetValue(Id, out var session)    ||
                session.ValidUntil <= now)
            {
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);
            }

            // Paid for: what it bought, whatever the EVSE says now.
            if (session.IsKept)
                return KeptView(session, now);

            // The station of a session the file no longer names is gone with it.
            var station = webPayments.StationsOrNone.FirstOrDefault(candidate => candidate.PayId == session.PayId);

            if (station is null)
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);

            if (WhyNotSoldAt(station, session.EVSEId, now, out var view) is String reason)
                return WebPaymentAnswer.Refused(reason);

            return Sold(session, view!);

        }

        #endregion


        #region (private) WhyNotSoldAt(Station, EVSEId, Now, out View)

        /// <summary>
        /// Why no charge can be sold at the EVSE now - or null, and the
        /// charging point with its price.
        /// </summary>
        private String? WhyNotSoldAt(WebPaymentStation  Station,
                                     UInt16             EVSEId,
                                     DateTimeOffset     Now,
                                     out JObject?       View)
        {

            View = null;

            if (!IsConnected(Station.Station.ToString()))
                return WebPaymentReasons.Offline;

            // Somebody else's payment is under way there: the EVSE may still
            // say it is free, and nobody gets to pay for it twice.
            if (SessionHolding(Station.Station.ToString(), EVSEId) is not null ||
                EVTalerChargeAt(Station.Station.ToString(), EVSEId) is not null ||
                EVTalerPageAt  (Station.Station.ToString(), EVSEId) is not null)
                return WebPaymentReasons.Busy;

            // An EVSE the station never spoke of is none of its own, as far as
            // anybody here can tell - and a URL with another number typed in.
            if (!evseStatuses.TryGetValue((Station.Station.ToString(), EVSEId), out var status))
                return WebPaymentReasons.Invalid;

            if (status == StatusType.CHARGING || status == StatusType.BLOCKED)
                return WebPaymentReasons.Occupied;

            if (status == StatusType.RESERVED)
                return WebPaymentReasons.Reserved;

            if (status != StatusType.AVAILABLE)
                return WebPaymentReasons.OutOfOrder;

            var (location, evse) = WhereItStands(Station.Station, EVSEId);

            var tariff = AdHocTariffOf(Station, evse, Now);

            if (tariff is null)
            {
                Log.Warning($"The payment page has no price for the EVSE {EVSEId} of {Station}: no ad hoc tariff of OCPI 2.3.0 in force is named by its connectors or by '{WebPaymentsConfiguration.SectionName}'.", "webpayment", "tariffs");
                return WebPaymentReasons.NoPrice;
            }

            // Without a price per kWh there is no Arbeitspreis to show (PAngV
            // § 14), and at 50 kW and more no price AFIR Art. 5(4) allows:
            // see section 12 of docs/WebPayment-Concept.md in CSMSCLI.
            if (!tariff.TariffElements.Any(element => element.PriceComponents.Any(price => price.Type == TariffDimension.ENERGY)))
            {
                Log.Warning($"The payment page sells nothing at the EVSE {EVSEId} of {Station}: its ad hoc tariff '{tariff.Id}' has no price per kWh.", "webpayment", "tariffs");
                return WebPaymentReasons.NoPrice;
            }

            var timeZone = TimeZoneOf(location);

            View = new JObject(

                       new JProperty("station",  new JObject(
                                                     new JProperty("payId",     Station.PayId),
                                                     new JProperty("operator",  location?.Operator?.Name ?? BusinessDetails.Name),
                                                     new JProperty("location",  location is null
                                                                                    ? null
                                                                                    : new JObject(
                                                                                          new JProperty("name",        location.Name),
                                                                                          new JProperty("address",     location.Address),
                                                                                          new JProperty("postalCode",  location.PostalCode),
                                                                                          new JProperty("city",        location.City),
                                                                                          new JProperty("country",     location.Country.Alpha3Code)
                                                                                      ))
                                                 )),

                       new JProperty("evse",     new JObject(
                                                     new JProperty("id",        EVSEId),
                                                     new JProperty("evseId",    evse?.EVSEId?.ToString()),
                                                     new JProperty("status",    status.ToString())
                                                 )),

                       new JProperty("tariff",   AdHocTariff.ToJSON(tariff, timeZone, Now)),

                       new JProperty("payment",  PaymentJSON(Station, tariff.Currency.ISOCode)),

                       // Paying in steps with GNU Taler, where the page offers it here.
                       new JProperty("evTaler",  EVTalerEVSEOf(Station, EVSEId) is not null)

                   );

            return null;

        }

        #endregion

        #region (private) WhereItStands(Station, EVSEId)

        /// <summary>
        /// The location of OCPI 2.3.0 the station stands at, and the EVSE of it
        /// that is the station's - either, both or none.
        /// </summary>
        private (V.Location? Location, V.EVSE? EVSE) WhereItStands(NetworkingNode_Id  Station,
                                                                   UInt16             EVSEId)
        {

            var version = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault();

            if (version is null)
                return (null, null);

            foreach (var locationId in version.StationsAtLocations.LocationsOf(Station))
            {

                if (!version.CommonAPI.TryGetLocation(PartyId, locationId, out var location))
                    continue;

                var evse = EVSE_UId.TryParse(OCPIv2_3_0.EVSEUIdOf(Station, EVSEId), out var uid) &&
                           location.TryGetEVSE(uid, out var found)
                               ? found
                               : null;

                return (location, evse);

            }

            return (null, null);

        }

        #endregion

        #region (private) AdHocTariffOf(Station, EVSE, Now)

        /// <summary>
        /// The ad hoc tariff of OCPI 2.3.0 in force now for the EVSE: the first
        /// one its connectors name, or else the one the file names for the
        /// station - and null where there is none.
        /// </summary>
        private V.Tariff? AdHocTariffOf(WebPaymentStation  Station,
                                        V.EVSE?            EVSE,
                                        DateTimeOffset     Now)
        {

            var version = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault();

            if (version is null)
                return null;

            var named = (EVSE?.Connectors ?? []).SelectMany(connector => connector.TariffIds).ToList();

            if (Station.TariffId is Tariff_Id fromTheFile)
                named.Add(fromTheFile);

            foreach (var tariffId in named.Distinct())
                if (version.CommonAPI.TryGetTariff(PartyId, tariffId, out var tariff) &&
                    AdHocTariff.IsAdHoc   (tariff) &&
                    AdHocTariff.IsValidAt (tariff, Now))
                {
                    return tariff;
                }

            return null;

        }

        #endregion

        #region (private) TimeZoneOf(Location)

        /// <summary>
        /// The time zone a tariff's times of day are read in: the location's,
        /// or this machine's where there is none or it is not known here.
        /// </summary>
        private static TimeZoneInfo TimeZoneOf(V.Location? Location)

            => Location?.TimeZone is String name &&
               TimeZoneInfo.TryFindSystemTimeZoneById(name, out var zone)
                   ? zone
                   : TimeZoneInfo.Local;

        #endregion

        #region (private) OpenWebPaymentSession(Station, EVSEId, Now)

        /// <summary>
        /// A session for a page opened with a good code, under an id of 128
        /// random bits - the oldest let go of where there are too many.
        /// </summary>
        private WebPaymentSession OpenWebPaymentSession(WebPaymentStation  Station,
                                                        UInt16             EVSEId,
                                                        String             Code,
                                                        DateTimeOffset     Now)
        {

            foreach (var gone in paySessions.Where(pair => !pair.Value.IsKept && pair.Value.ValidUntil <= Now).Select(pair => pair.Key).ToArray())
                paySessions.TryRemove(gone, out _);

            // Only the ones nothing was paid for make room.
            var looked = paySessions.Where(pair => !pair.Value.IsKept).ToArray();

            if (looked.Length >= MaxWebPaymentSessions)
                foreach (var oldest in looked.OrderBy(pair => pair.Value.Opened).Take(looked.Length - MaxWebPaymentSessions + 1).Select(pair => pair.Key))
                    paySessions.TryRemove(oldest, out _);

            var session = new WebPaymentSession(
                              WebPaymentSession.NewId(),
                              Station.PayId,
                              Station.Station.ToString(),
                              EVSEId,
                              Now,
                              Now + WebPaymentSessionLifetime
                          ) {
                              Code = Code
                          };

            paySessions[session.Id] = session;

            return session;

        }

        #endregion

        #region (private static) Sold(Session, View)

        /// <summary>
        /// The answer of a page that can sell a charge: the session, and what
        /// it sells.
        /// </summary>
        private static WebPaymentAnswer Sold(WebPaymentSession  Session,
                                             JObject            View)
        {

            var json = new JObject(
                           new JProperty("ok",          true),
                           new JProperty("session",     Session.Id),
                           new JProperty("state",       WebPaymentSession.StateName(Session.State)),
                           new JProperty("validUntil",  Session.ValidUntil.ToString("o"))
                       );

            foreach (var property in View.Properties())
                json.Add(property.Name, property.Value);

            return new WebPaymentAnswer(true, null, json);

        }

        #endregion

    }

}
