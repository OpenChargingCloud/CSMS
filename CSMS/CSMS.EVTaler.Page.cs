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
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

using Newtonsoft.Json.Linq;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;

using org.GraphDefined.Vanaheimr.Illias;

using VerificationResult = cloud.charging.open.chargy.VerificationResult;
using cloud.charging.open.protocols.WWCP.POI;

using cloud.charging.open.CSMS.Configuration;
using cloud.charging.open.CSMS.WebPayments;

using EVSE_Id     = cloud.charging.open.protocols.WWCP.POI.EVSE_Id;
using IllCOSE     = org.GraphDefined.Vanaheimr.COSE.COSEAlgorithm;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// An EV Taler session the web payment page asked for: what it is told,
    /// in order, as the page and an app read it - and the checks of every
    /// offer before either sees it.
    /// </summary>
    /// <remarks>
    /// The events are those of the offers server of WWCP_POI - "offer",
    /// "refused", "paid", "unpaid", "meterValue", "stopped", "settlement" -,
    /// numbered from 1, so that an app reads them as it reads that server's.
    /// </remarks>
    public sealed class EVTalerPageSession : IEVTalerSessionEvents
    {

        #region Data

        private readonly Lock                  sessionLock  = new ();
        private readonly List<JObject>         events       = [];
        private          TaskCompletionSource  nextEvent    = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Byte[]                keyHash;
        private readonly Func<EVTalerPageSession, Task>  onRefused;
        private readonly Action<EVTalerPageSession>      onStopped;

        #endregion

        #region Properties

        /// <summary>The EV Taler session; the idToken its charge is started with.</summary>
        public String                 SessionId     { get; }

        /// <summary>The session of the page it was asked for at.</summary>
        public String                 PageSession   { get; }

        /// <summary>The station, as it connects.</summary>
        public String                 Station       { get; }

        /// <summary>The EVSE of the station, by its number.</summary>
        public UInt16                 EVSEId        { get; }

        /// <summary>What the driver asked for.</summary>
        public EVTalerSessionRequest  Request       { get; }

        /// <summary>The checks of every offer.</summary>
        public EVTalerOfferChecker    Checker       { get; }

        /// <summary>The charging point and its price, as the page showed them when it was asked for.</summary>
        public JObject                View          { get; }

        /// <summary>When it was asked for.</summary>
        public DateTimeOffset         Created       { get; }

        /// <summary>When it stopped, once it did.</summary>
        public DateTimeOffset?        StoppedAt     { get; private set; }

        /// <summary>When it was settled, once it was.</summary>
        public DateTimeOffset?        SettledAt     { get; private set; }

        /// <summary>How many events there are.</summary>
        public UInt64 LastEvent
        {
            get
            {
                lock (sessionLock)
                {
                    return (UInt64) events.Count;
                }
            }
        }

        #endregion

        #region Constructor(s)

        internal EVTalerPageSession(String                           SessionId,
                                    String                           PageSession,
                                    String                           Key,
                                    String                           Station,
                                    UInt16                           EVSEId,
                                    EVTalerSessionRequest            Request,
                                    EVTalerOfferChecker              Checker,
                                    JObject                          View,
                                    DateTimeOffset                   Created,
                                    Func<EVTalerPageSession, Task>   OnRefused,
                                    Action<EVTalerPageSession>       OnStopped)
        {
            this.SessionId    = SessionId;
            this.PageSession  = PageSession;
            this.keyHash      = SHA256.HashData(Encoding.UTF8.GetBytes(Key));
            this.Station      = Station;
            this.EVSEId       = EVSEId;
            this.Request      = Request;
            this.Checker      = Checker;
            this.View         = View;
            this.Created      = Created;
            this.onRefused    = OnRefused;
            this.onStopped    = OnStopped;
        }

        #endregion


        #region IsKey(Key)

        /// <summary>
        /// Whether the given key is the one handed out with the start: only it
        /// may stop the session.
        /// </summary>
        public Boolean IsKey(String? Key)

            => Key is not null &&
               CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(Key)), keyHash);

        #endregion

        #region EventsAfter(After)

        /// <summary>
        /// The events after the given number, and a task that completes with the
        /// next one.
        /// </summary>
        public (IReadOnlyList<JObject> Events, Task Next) EventsAfter(UInt64 After)
        {
            lock (sessionLock)
            {
                return ((UInt64) events.Count > After
                            ? [.. events.Skip((Int32) Math.Min(After, Int32.MaxValue)).Select(json => (JObject) json.DeepClone())]
                            : [],
                        nextEvent.Task);
            }
        }

        #endregion

        #region ToJSON(APIBase)

        /// <summary>
        /// Where it stands, as the page and an app read it.
        /// </summary>
        public JObject ToJSON(String APIBase)

            => JSONObject.Create(
                   new JProperty("sessionId",  SessionId),
                   new JProperty("exchange",   Request.Exchange),
                   new JProperty("step",       Request.Step.ToJSON()),
                   Request.Cap.HasValue
                       ? new JProperty("cap",  EVTalerAmounts.WriteDecimal(Request.Cap.Value))
                       : null,
                   new JProperty("events",     $"{APIBase}/sessions/{Uri.EscapeDataString(PageSession)}/evtaler/events"),
                   new JProperty("lastEvent",  LastEvent),
                   new JProperty("stopped",    StoppedAt.HasValue),
                   new JProperty("settled",    SettledAt.HasValue)
               );

        #endregion


        #region (private) Add(Type, Properties)

        private void Add(String              Type,
                         params JProperty[]  Properties)
        {

            TaskCompletionSource woken;

            lock (sessionLock)
            {

                var json = new JObject(new JProperty("seq",  events.Count + 1),
                                       new JProperty("type", Type));

                foreach (var property in Properties)
                    json.Add(property);

                events.Add(json);

                woken      = nextEvent;
                nextEvent  = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            }

            woken.TrySetResult();

        }

        #endregion

        #region IEVTalerSessionEvents

        /// <summary>
        /// An offer of the backend: shown only once it passed every check; an
        /// offer that does not ends the session, as the offers server ends it.
        /// </summary>
        public async Task<EVTalerOfferResult> Offer(EVTalerOffer Offer)
        {

            if (Checker.TryAccept(Offer, out var verified, out var error))
            {

                var terms = verified.Terms;

                Add("offer",
                    new JProperty("step",           Offer.Step),
                    new JProperty("orderId",        Offer.OrderId),
                    new JProperty("talerPayURI",    Offer.TalerPayURI),
                    new JProperty("amount",         $"{terms.Currency}:{EVTalerAmounts.Write(terms.Amount, terms.Currency)}"),
                    new JProperty("covers",         verified.Step.Covers.ToJSON()),
                    new JProperty("payDeadline",    terms.PayDeadline.ToISO8601()),
                    new JProperty("contractTerms",  Offer.ContractTerms.DeepClone()));

                return new EVTalerOfferResult(true, null);

            }

            Add("refused",
                new JProperty("step",         Offer.Step),
                new JProperty("description",  error));

            Checker.End();

            await onRefused(this);

            return new EVTalerOfferResult(false, error);

        }

        public Task Paid(UInt32  Step,
                         String  OrderId)
        {
            Add("paid",
                new JProperty("step",     Step),
                new JProperty("orderId",  OrderId));
            return Task.CompletedTask;
        }

        public Task Unpaid(UInt32  Step,
                           String  OrderId)
        {
            Add("unpaid",
                new JProperty("step",     Step),
                new JProperty("orderId",  OrderId));
            return Task.CompletedTask;
        }

        public Task MeterValue(EVTalerSignedMeterValue  Value,
                               String                   At)
        {
            Checker.MeterValue(Value, At);
            Add("meterValue",
                new JProperty("at",                At),
                new JProperty("signedMeterValue",  Value.ToJSON()));
            return Task.CompletedTask;
        }

        public Task Stopped(String   Reason,
                            String?  Description   = null)
        {

            Checker.End();

            lock (sessionLock)
                StoppedAt ??= DateTimeOffset.UtcNow;

            // The EVSE is free for the next one: what is left is settling.
            onStopped(this);

            // What the backend says of why is for the log, not for the street.
            Add("stopped",
                new JProperty("reason", Reason));

            return Task.CompletedTask;

        }

        public Task Settlement(EVTalerSettlement?          Statement,
                               IEnumerable<EVTalerRefund>  Refunds)
        {

            Checker.End();

            lock (sessionLock)
            {
                StoppedAt  ??= DateTimeOffset.UtcNow;
                SettledAt  ??= DateTimeOffset.UtcNow;
            }

            onStopped(this);

            var properties = new List<JProperty>();

            if (Statement is not null)
                properties.Add(new JProperty("statement", Statement.JSON.DeepClone()));

            properties.Add(new JProperty("refunds", new JArray(Refunds.Select(refund => refund.ToJSON()))));

            Add("settlement", [.. properties]);

            return Task.CompletedTask;

        }

        #endregion

        public override String ToString()
            => $"EV Taler {SessionId} at the EVSE {EVSEId} of {Station}";

    }


    /// <summary>
    /// Why an EV Taler session was not started on the page, in the words the
    /// page translates.
    /// </summary>
    public static class EVTalerPageReasons
    {

        /// <summary>The step asked for is not one sold here: "acceptedSteps" says which are.</summary>
        public const String  StepNotAccepted  = "evTalerStep";

        /// <summary>The exchange asked for is not one the merchant takes.</summary>
        public const String  Exchange         = "evTalerExchange";

        /// <summary>No offer could be made, or none that passed the checks: try again later, or pay otherwise.</summary>
        public const String  Failed           = "evTalerFailed";

        /// <summary>What was asked for is not an EV Taler session.</summary>
        public const String  Invalid          = "evTalerInvalid";

    }


    /// <summary>
    /// EV Taler on the web payment page (concepts/EVTaler.md of WWCP_POI,
    /// decision D10): the page asks the backend of EV Taler sessions in
    /// process, with the session it opened as the proof that somebody stands
    /// at the EVSE.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The page session is the presence proof.</b> Its code was checked
    /// when the page was opened - this slot or the one before or after it -
    /// and is used up by the start, as paying uses it up: a second phone with
    /// a photograph of the same QR code gets as far as the price.
    /// </para>
    /// <para>
    /// <b>Proven, and checked.</b> Before a session is asked for, the station
    /// of the EVSE is read from the roaming network with its proof and its
    /// price statements, verified against the trust anchor of the file. Every
    /// offer of the backend is checked against them by an
    /// <see cref="EVTalerOfferChecker"/> before the page shows it; one that
    /// fails ends the session.
    /// </para>
    /// <para>
    /// <b>One per EVSE.</b> From the start until it stopped, an EV Taler
    /// session holds its EVSE: neither the page nor another session sells it.
    /// </para>
    /// <para>
    /// <b>In memory</b>, as the backend keeps its sessions (concepts/EVTaler.md,
    /// 11, point 10) - but for what the roaming network was seen to say last,
    /// which is kept between starts (see <see cref="EVTalerSeenStore"/>).
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// The file what the roaming network was seen to say last is kept in,
        /// beside the payment sessions.
        /// </summary>
        public const           String    EVTalerSeenFileName       = "evtaler-seen.json";

        /// <summary>
        /// The most EV Taler sessions of the page kept at once.
        /// </summary>
        public const           Int32     MaxEVTalerPageSessions     = 10_000;

        /// <summary>
        /// The longest an app waits for the next event in one question.
        /// </summary>
        public static readonly TimeSpan  MaxEVTalerEventWait        = TimeSpan.FromSeconds(25);

        /// <summary>
        /// How long the proof of a station read from the roaming network is
        /// used again by default.
        /// </summary>
        public static readonly TimeSpan  DefaultEVTalerProofLifetime = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long a server of the roaming network has for one answer. Less
        /// than what WWCP_POI waits by itself: the driver stands at the station.
        /// </summary>
        public static readonly TimeSpan  EVTalerProofRequestTimeout = TimeSpan.FromSeconds(5);

        /// <summary>
        /// How long all servers of the roaming network have to prove an EVSE,
        /// together.
        /// </summary>
        public static readonly TimeSpan  EVTalerProofTimeout        = TimeSpan.FromSeconds(12);

        /// <summary>
        /// How long a session of the page is kept after it was settled: its
        /// link still shows the settlement.
        /// </summary>
        public static readonly TimeSpan  KeepSettledEVTalerFor      = TimeSpan.FromDays(3);

        private readonly ConcurrentDictionary<String, EVTalerPageSession>                     evTalerPages    = new (StringComparer.Ordinal);
        private readonly ConcurrentDictionary<(String Station, UInt16 EVSE), String>          evTalerHeld     = new ();
        private readonly ConcurrentDictionary<String, (ProvenEVSE EVSE, DateTimeOffset At)>   evTalerProofs   = new (StringComparer.Ordinal);
        private readonly Lock                                                                 evTalerPageLock = new ();

        // What the roaming network was seen to say last, also before the last
        // start: a server saying something older is passed over.
        private          LastSeenVersions                                                     evTalerLastSeen = new ();
        private          EVTalerSeenStore?                                                    evTalerSeenStore;

        private          AsymmetricKeyParameter?        evTalerSettlementKey;
        private          IllCOSE?                       evTalerSettlementAlgorithm;
        private          EVTalerStepBackend?            evTalerBackend;
        private          ChargingStationProofClient?    evTalerProofClient;

        #endregion

        #region Properties

        /// <summary>
        /// Whether the page offers EV Taler at all.
        /// </summary>
        public Boolean                    EVTalerOffered
            => webPayments.EVTaler is not null && evTalerSettlementKey is not null;

        /// <summary>
        /// Who the merchant backend is reached through: for the tests, before
        /// the first EV Taler session; the network where it is null.
        /// </summary>
        public HttpMessageHandler?        EVTalerMerchantHandler    { get; set; }

        /// <summary>
        /// Who the roaming network is read through: for the tests, before the
        /// first EV Taler session; the network where it is null.
        /// </summary>
        public HttpMessageHandler?        EVTalerProofHandler       { get; set; }

        /// <summary>
        /// How long the proof of a station read from the roaming network is
        /// used again.
        /// </summary>
        public TimeSpan                   EVTalerProofLifetime      { get; set; } = DefaultEVTalerProofLifetime;

        /// <summary>
        /// The backend of EV Taler sessions, built at its first use - null
        /// where the page offers no EV Taler.
        /// </summary>
        public EVTalerStepBackend?        EVTalerBackend
        {
            get
            {

                if (!EVTalerOffered)
                    return null;

                lock (evTalerPageLock)
                {

                    if (evTalerBackend is null)
                    {

                        var configuration  = webPayments.EVTaler!;
                        var publicKey      = POIPublicKey.From(evTalerSettlementKey!);

                        evTalerBackend     = new EVTalerStepBackend(configuration.TrustAnchor.Id,
                                                                    configuration.OperatorId,
                                                                    new TalerMerchantClient(configuration.MerchantURL,
                                                                                            configuration.MerchantAccessToken,
                                                                                            EVTalerMerchantHandler),
                                                                    this,
                                                                    VerifyEVTalerMeterValue,
                                                                    evTalerSettlementKey!,
                                                                    publicKey.Id,
                                                                    evTalerSettlementAlgorithm!.Value,
                                                                    TimeProvider);

                        evTalerBackend.OnError += (session, description) => Log.Warning($"EV Taler {session}: {description}", "evtaler");

                    }

                    return evTalerBackend;

                }

            }
        }

        /// <summary>
        /// The EV Taler sessions of the page that are kept.
        /// </summary>
        public IEnumerable<EVTalerPageSession> EVTalerPageSessions
            => evTalerPages.Values;

        /// <summary>
        /// What was seen of each roaming network: the revision of its version
        /// seen last, when that was attested, and of how many pools, stations
        /// and EVSEs a price statement was seen.
        /// </summary>
        public IReadOnlyList<(RoamingNetwork_Id Id, UInt64 Revision, String AttestedAt, Int32 PriceStatements)> EVTalerSeen

            => [ .. ((JArray) evTalerLastSeen.ToJSON()[LastSeenVersions.PropertyKeys.RoamingNetworks]!).
                        Select(network => (RoamingNetwork_Id.Parse(network[LastSeenVersions.PropertyKeys.RoamingNetworkId]!.Value<String>()!),
                                           network[LastSeenVersions.PropertyKeys.Revision]!.Value<UInt64>(),
                                           network[LastSeenVersions.PropertyKeys.AttestedAt]!.Value<String>()!,
                                           ((JArray) network[LastSeenVersions.PropertyKeys.PriceStatements]!).Count)) ];

        #endregion


        #region (private) BuildEVTalerPage()

        /// <summary>
        /// Read the key the settlements are signed with, where the file sets up
        /// EV Taler: a key that cannot be read stops the start, as any other
        /// mistake of the file does. And what the roaming network was seen to
        /// say last, which stops none.
        /// </summary>
        private void BuildEVTalerPage()
        {

            if (webPayments.EVTaler is not EVTalerConfiguration configuration)
                return;

            var path = Path.IsPathRooted(configuration.SettlementKeyFile)
                           ? configuration.SettlementKeyFile
                           : Path.Combine(Path.GetDirectoryName(ConfigFile.Path) ?? ".", configuration.SettlementKeyFile);

            if (!TryReadSettlementKey(path, out var key, out var algorithm, out var error))
                throw new InvalidOperationException($"'{ConfigFile.Path}': '{WebPaymentsConfiguration.SectionName}.evTaler.settlementKeyFile' {error}");

            evTalerSettlementKey        = key;
            evTalerSettlementAlgorithm  = algorithm;

            evTalerSeenStore            = new EVTalerSeenStore(Path.Combine(Path.GetDirectoryName(ConfigFile.Path) ?? ".", WebPaymentsDirectoryName, EVTalerSeenFileName));
            evTalerSeenStore.OnProblem += problem => Log.Warning(problem, "evtaler", "poi", "store");
            evTalerLastSeen             = evTalerSeenStore.Load();

            Log.Info($"The web payment page offers {configuration}; its settlements are signed with the key {POIPublicKey.From(key).Id}.", "evtaler", "config");

        }

        #endregion

        #region (static) TryReadSettlementKey(Path, out Key, out Algorithm, out Error)

        /// <summary>
        /// The private key of an elliptic curve of NIST, in a PEM file, and the
        /// COSE algorithm it signs with: ES256 for P-256, ES384 for P-384,
        /// ES512 for P-521.
        /// </summary>
        public static Boolean TryReadSettlementKey(String                                            Path,
                                                   [NotNullWhen(true)]  out AsymmetricKeyParameter?  Key,
                                                   [NotNullWhen(true)]  out IllCOSE?                 Algorithm,
                                                   [NotNullWhen(false)] out String?                  Error)
        {

            Key        = null;
            Algorithm  = null;

            Object? read;

            try
            {
                using var reader = new StreamReader(Path);
                read = new PemReader(reader).ReadObject();
            }
            catch (FileNotFoundException)
            {
                Error = $"'{Path}' is not there.";
                return false;
            }
            catch (DirectoryNotFoundException)
            {
                Error = $"'{Path}' is not there.";
                return false;
            }
            catch (Exception e)
            {
                Error = $"'{Path}' could not be read: {e.Message}";
                return false;
            }

            var key = read switch {
                          AsymmetricCipherKeyPair pair     => pair.Private,
                          AsymmetricKeyParameter  single   => single,
                          _                                => null
                      };

            if (key is not ECPrivateKeyParameters ecKey)
            {
                Error = $"'{Path}' holds no private key of an elliptic curve.";
                return false;
            }

            Algorithm = ecKey.Parameters.Curve.FieldSize switch {
                            256  => IllCOSE.ES256,
                            384  => IllCOSE.ES384,
                            521  => IllCOSE.ES512,
                            _    => null
                        };

            if (Algorithm is null)
            {
                Error = $"'{Path}' holds a key of a curve of {ecKey.Parameters.Curve.FieldSize} bits: P-256, P-384 or P-521, please.";
                return false;
            }

            Key    = ecKey;
            Error  = null;
            return true;

        }

        #endregion

        #region (private) LetGoOfEVTalerPage()

        private void LetGoOfEVTalerPage()
        {
            evTalerProofClient?.Dispose();
            evTalerProofClient = null;
        }

        #endregion


        #region (private) EVTalerEVSEOf(Station, EVSEId)

        /// <summary>
        /// The EVSE of the station as the roaming network names it, where the
        /// page can sell EV Taler there at all: a station of OCPP 2.1, whose
        /// EVSE of OCPI has the name of the operator of the file.
        /// </summary>
        private EVSE_Id? EVTalerEVSEOf(WebPaymentStation  Station,
                                       UInt16             EVSEId)
        {

            if (webPayments.EVTaler is not EVTalerConfiguration configuration ||
                !EVTalerOffered                                              ||
                SpeaksOCPP16(Station.Station))
            {
                return null;
            }

            var (_, evse) = WhereItStands(Station.Station, EVSEId);

            return evse?.EVSEId?.ToString() is String name &&
                   EVSE_Id.TryParse(name, out var evseId)  &&
                   evseId.OperatorId == configuration.OperatorId
                       ? evseId
                       : null;

        }

        #endregion

        #region (private) EVTalerPageAt(Station, EVSEId)

        /// <summary>
        /// The session of the page an EV Taler session holds the EVSE for,
        /// where one does.
        /// </summary>
        private String? EVTalerPageAt(String  Station,
                                      UInt16  EVSEId)

            => evTalerHeld.TryGetValue((Station, EVSEId), out var pageSession)
                   ? pageSession
                   : null;

        #endregion

        #region (private) ProveEVTalerEVSE(EVSEId)

        /// <summary>
        /// The EVSE with its station and its price statements, as the roaming
        /// network proves them now - or why not.
        /// </summary>
        /// <remarks>
        /// A price statement without an end is valid until the next one, so a
        /// server that never got the next one, or keeps it back, still gives an
        /// old price validly signed. What was seen last is therefore remembered,
        /// also between starts: a server saying something older is passed over,
        /// the next one is asked, and the log says so also where that one proves
        /// the EVSE.
        /// </remarks>
        private async Task<ChargingStationProofResult> ProveEVTalerEVSE(EVSE_Id EVSEId)
        {

            var now  = TimeProvider.GetUtcNow();
            var name = EVSEId.ToString();

            if (evTalerProofs.TryGetValue(name, out var cached) &&
                cached.At + EVTalerProofLifetime > now)
            {
                return ChargingStationProofResult.Proven(cached.EVSE);
            }

            ChargingStationProofClient client;

            lock (evTalerPageLock)
                client = evTalerProofClient ??= new ChargingStationProofClient(
                                                     EVTalerProofHandler,
                                                     RequestTimeout:  EVTalerProofRequestTimeout,
                                                     TimeProvider:    TimeProvider,
                                                     TotalTimeout:    EVTalerProofTimeout
                                                 );

            var result = await client.GetEVSE(webPayments.EVTaler!.TrustAnchor, EVSEId, LastSeen: evTalerLastSeen);

            // Before anybody is offered the price: one that was offered is one
            // that is known at the next start.
            evTalerSeenStore?.Save(evTalerLastSeen);

            foreach (var outdated in result.OutdatedAnswers)
                Log.Warning($"'{outdated.URL}' says something older of the EVSE '{EVSEId}' than was seen before, or contradicts it, and is passed over: {outdated.Description}", "evtaler", "poi", "outdated");

            if (result.IsProven)
                evTalerProofs[name] = (result.EVSE!, now);

            else
                Log.Warning($"The EVSE '{EVSEId}' is not proven in the roaming network '{webPayments.EVTaler!.TrustAnchor.Id}': {result.ErrorResponse}", "evtaler", "poi");

            return result;

        }

        #endregion

        #region ForgetEVTalerSeen(RoamingNetworkId, out Written)

        /// <summary>
        /// Forget what was seen of the given roaming network, by hand: where
        /// its operator began counting its price statements anew, every one of
        /// them is an older one until then. The next valid answer is taken as
        /// the first one, also that of a server that stayed behind.
        /// </summary>
        /// <param name="RoamingNetworkId">The roaming network.</param>
        /// <param name="Written">Whether it is forgotten at the next start, too.</param>
        /// <returns>Whether anything was seen of it.</returns>
        public Boolean ForgetEVTalerSeen(RoamingNetwork_Id  RoamingNetworkId,
                                         out Boolean        Written)
        {

            var seen = evTalerLastSeen.Forget(RoamingNetworkId);

            // What was proven a moment ago goes by what is forgotten now.
            evTalerProofs.Clear();

            Written = evTalerSeenStore?.Save(evTalerLastSeen) ?? false;

            return seen;

        }

        #endregion


        #region EVTalerOptionsOf(Id, Caller)

        /// <summary>
        /// What a session of EV Taler at the EVSE of the page session can be
        /// asked for: the steps, the exchanges of the merchant, and the rates -
        /// as the roaming network proves them.
        /// </summary>
        /// <param name="Id">The session of the page.</param>
        /// <param name="Caller">Who asks: the client's address, as a key of the rate limit.</param>
        public async Task<WebPaymentAnswer> EVTalerOptionsOf(String?  Id,
                                                             String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (viewsPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter);

            if (String.IsNullOrEmpty(Id) ||
                !paySessions.TryGetValue(Id, out var session))
            {
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);
            }

            if (evTalerPages.ContainsKey(Id) || session.IsKept)
                return WebPaymentAnswer.Refused(WebPaymentReasons.NotNow);

            if (session.ValidUntil <= now)
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);

            var station = webPayments.StationsOrNone.FirstOrDefault(candidate => candidate.PayId == session.PayId);

            if (station is null)
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);

            if (EVTalerEVSEOf(station, session.EVSEId) is not EVSE_Id evseId)
                return WebPaymentAnswer.Refused(WebPaymentReasons.NoPayment);

            var proven = await ProveEVTalerEVSE(evseId);

            if (!proven.IsProven)
                return WebPaymentAnswer.Refused(EVTalerPageReasons.Failed);

            var evse = proven.EVSE!;

            if (evse.Station.Operator[ChargingStationOperator.PropertyKeys.EVTaler] is not JObject merchantJSON ||
                !EVTalerMerchant.TryParse(merchantJSON, out var merchant, out _)                                 ||
                !EVTalerContractTerms.TryGetSessionPrices(evse.Station, evseId.ToString(), evse.PriceStatements, now, out var tariff, out _, out var elements, out var pricesError))
            {
                Log.Warning($"The EVSE '{evseId}' is proven without an EV Taler merchant or prices of its sessions.", "evtaler", "poi");
                return WebPaymentAnswer.Refused(EVTalerPageReasons.Failed);
            }

            var currency = tariff[ChargingTariff.PropertyKeys.Currency]!.Value<String>()!;

            if (!EVTalerRates.TryOf(currency, tariff, elements, out var rates, out var reason))
            {
                Log.Warning($"The sessions at the EVSE '{evseId}' are not priced as EV Taler steps are: {reason}.", "evtaler", "poi");
                return WebPaymentAnswer.Refused(EVTalerPageReasons.Failed);
            }

            var steps = (EVTalerBackend?.StepSizes ?? EVTalerStepBackend.DefaultStepSizes).
                            Where(step => (step.Unit == EVTalerCovers.KWh     && rates.EnergyPerKWh.HasValue) ||
                                          (step.Unit == EVTalerCovers.Minutes && rates.TimePerHour. HasValue)).
                            ToArray();

            return new WebPaymentAnswer(true, null, new JObject(
                       new JProperty("ok",         true),
                       new JProperty("session",    Id),
                       new JProperty("evseId",     evseId.ToString()),
                       new JProperty("currency",   currency),
                       new JProperty("rates",      JSONObject.Create(
                                                       rates.EnergyPerKWh.HasValue ? new JProperty("perKWh",  EVTalerAmounts.WriteDecimal(rates.EnergyPerKWh.Value)) : null,
                                                       rates.TimePerHour. HasValue ? new JProperty("perHour", EVTalerAmounts.WriteDecimal(rates.TimePerHour. Value)) : null,
                                                       rates.FlatFee.     HasValue ? new JProperty("flat",    EVTalerAmounts.WriteDecimal(rates.FlatFee.     Value)) : null
                                                   )),
                       new JProperty("steps",      new JArray(steps.Select(step => step.ToJSON()))),
                       new JProperty("exchanges",  new JArray(merchant.Exchanges.
                                                                       Where (exchange => exchange.Currency.ISOCode == currency).
                                                                       Select(exchange => JSONObject.Create(
                                                                                              new JProperty("masterPublicKey",  exchange.MasterPublicKey),
                                                                                              new JProperty("baseURL",          exchange.BaseURL.ToString()),
                                                                                              new JProperty("currency",         exchange.Currency.ISOCode),
                                                                                              exchange.Name.IsNotNullOrEmpty()
                                                                                                  ? new JProperty("name", exchange.Name.FirstText())
                                                                                                  : null
                                                                                          ))))
                   ));

        }

        #endregion

        #region StartEVTaler(Id, Request, Caller)

        /// <summary>
        /// "Pay with GNU Taler" on the page: ask the backend for an EV Taler
        /// session at the EVSE of the page session - its first offer is among
        /// the events of the answer.
        /// </summary>
        /// <param name="Id">The session of the page.</param>
        /// <param name="Request">What the driver asks for: {"exchange", "step", "cap"}.</param>
        /// <param name="Caller">Who asks: the client's address, as a key of the rate limit.</param>
        /// <returns>The answer, and the key that may stop the session - for the page alone.</returns>
        public async Task<(WebPaymentAnswer Answer, String? Key)> StartEVTaler(String?  Id,
                                                                               JObject  Request,
                                                                               String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (checksPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return (WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter), null);

            if (String.IsNullOrEmpty(Id)                       ||
                !paySessions.TryGetValue(Id, out var session)  ||
                session.ValidUntil <= now)
            {
                return (WebPaymentAnswer.Refused(WebPaymentReasons.Gone), null);
            }

            if (session.IsKept || evTalerPages.ContainsKey(Id))
                return (WebPaymentAnswer.Refused(WebPaymentReasons.NotNow), null);

            var station = webPayments.StationsOrNone.FirstOrDefault(candidate => candidate.PayId == session.PayId);

            if (station is null)
                return (WebPaymentAnswer.Refused(WebPaymentReasons.Gone), null);

            if (EVTalerEVSEOf(station, session.EVSEId) is not EVSE_Id evseId ||
                EVTalerBackend is not EVTalerStepBackend backend)
            {
                return (WebPaymentAnswer.Refused(WebPaymentReasons.NoPayment), null);
            }

            // The code was checked when the page was opened: it is not asked
            // for again, and nothing else of the request may stand in for it.
            var asked = (JObject) Request.DeepClone();
            asked.Remove("totp");

            if (!EVTalerSessionRequest.TryParse(asked, webPayments.EVTaler!.TrustAnchor.Id, evseId, out var request, out var requestError))
            {
                var invalid = WebPaymentAnswer.Refused(EVTalerPageReasons.Invalid);
                invalid.JSON["description"] = requestError;
                return (invalid, null);
            }

            // Everything the view was sold on, once more.
            if (WhyNotSoldAt(station, session.EVSEId, now, out var view) is String reason)
                return (WebPaymentAnswer.Refused(reason), null);

            var proven = await ProveEVTalerEVSE(evseId);

            if (!proven.IsProven)
                return (WebPaymentAnswer.Refused(EVTalerPageReasons.Failed), null);

            var evse       = proven.EVSE!;
            var sessionId  = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
            var key        = WebPaymentSession.NewKey();
            var stationId  = station.Station.ToString();

            EVTalerPageSession page;

            lock (payLock)
            {

                if (session.IsKept || evTalerPages.ContainsKey(Id))
                    return (WebPaymentAnswer.Refused(WebPaymentReasons.NotNow), null);

                if (SessionHolding(stationId, session.EVSEId) is not null ||
                    EVTalerChargeAt(stationId, session.EVSEId) is not null)
                {
                    return (WebPaymentAnswer.Refused(WebPaymentReasons.Busy), null);
                }

                if (!evTalerHeld.TryAdd((stationId, session.EVSEId), Id))
                    return (WebPaymentAnswer.Refused(WebPaymentReasons.Busy), null);

                // A code is used once: for paying, or for EV Taler.
                if (session.Code is null ||
                    !usedCodes.TryAdd($"{station.PayId.ToUpperInvariant()}|{session.EVSEId}|{session.Code}", now + station.Validity * 3))
                {
                    evTalerHeld.TryRemove(new KeyValuePair<(String, UInt16), String>((stationId, session.EVSEId), Id));
                    return (WebPaymentAnswer.Refused(WebPaymentReasons.Used), null);
                }

                session.Code = null;

                page = new EVTalerPageSession(sessionId,
                                              Id,
                                              key,
                                              stationId,
                                              session.EVSEId,
                                              request,
                                              new EVTalerOfferChecker(sessionId, request, evse.Station, evse.PriceStatements, VerifyEVTalerMeterValue),
                                              (JObject) view!.DeepClone(),
                                              now,
                                              refused => backend.StopSession(refused.SessionId, CancellationToken.None),
                                              ReleaseEVTalerEVSE);

                MakeRoomForEVTalerPages(now);

                evTalerPages[Id] = page;

            }

            EVTalerStartResult started;

            try
            {
                started = await backend.StartSession(new EVTalerSessionContext(sessionId, request, evse.Station, evse.PriceStatements, now, page),
                                                     CancellationToken.None);
            }
            catch (Exception e)
            {
                started = EVTalerStartResult.Failed(e.Message);
            }

            if (!started.Started)
            {

                evTalerPages.TryRemove(Id, out _);
                ReleaseEVTalerEVSE(page);

                Log.Notice($"No EV Taler session was started at the EVSE {session.EVSEId} of {station}: {started.Description}", "evtaler");

                var refusal = started.StatusCode switch {
                                  409  => WebPaymentAnswer.Refused(WebPaymentReasons.Busy),
                                  422  => started.AcceptedSteps.Count > 0
                                              ? WebPaymentAnswer.Refused(EVTalerPageReasons.StepNotAccepted)
                                              : WebPaymentAnswer.Refused(EVTalerPageReasons.Exchange),
                                  _    => WebPaymentAnswer.Refused(EVTalerPageReasons.Failed)
                              };

                if (started.AcceptedSteps.Count > 0)
                    refusal.JSON["acceptedSteps"] = new JArray(started.AcceptedSteps.Select(step => step.ToJSON()));

                return (refusal, null);

            }

            Log.Info($"An EV Taler session was started on the page at the EVSE {session.EVSEId} of {station}, in steps of {request.Step}.", "evtaler");

            return (EVTalerView(page, now), key);

        }

        #endregion

        #region EVTalerEvents(Id, After, Wait, Caller)

        /// <summary>
        /// The events of the EV Taler session of the page session after the
        /// given number - waiting up to the given time for the next one where
        /// there is none yet.
        /// </summary>
        public async Task<WebPaymentAnswer> EVTalerEvents(String?   Id,
                                                          UInt64    After,
                                                          TimeSpan  Wait,
                                                          String    Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (viewsPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter);

            if (String.IsNullOrEmpty(Id) || !evTalerPages.TryGetValue(Id, out var page))
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);

            var (events, next) = page.EventsAfter(After);

            if (events.Count == 0 && Wait > TimeSpan.Zero && !page.SettledAt.HasValue)
            {

                var wait = Wait < MaxEVTalerEventWait ? Wait : MaxEVTalerEventWait;

                await Task.WhenAny(next, Task.Delay(wait, TimeProvider));

                (events, _) = page.EventsAfter(After);

            }

            return new WebPaymentAnswer(true, null, new JObject(
                       new JProperty("ok",       true),
                       new JProperty("session",  Id),
                       new JProperty("events",   new JArray(events)),
                       new JProperty("ended",    page.SettledAt.HasValue && (UInt64) events.Count + After >= page.LastEvent)
                   ));

        }

        #endregion

        #region StopEVTaler(Id, Key, Caller)

        /// <summary>
        /// "Stop" on the page: end the EV Taler session - only with the key the
        /// start handed out.
        /// </summary>
        public async Task<WebPaymentAnswer> StopEVTaler(String?  Id,
                                                        String?  Key,
                                                        String   Caller)
        {

            var now = TimeProvider.GetUtcNow();

            if (checksPerAddress.TryAcquire(Caller, now) is { Allowed: false } tooOften)
                return WebPaymentAnswer.Refused(WebPaymentReasons.TooMany, tooOften.RetryAfter);

            if (String.IsNullOrEmpty(Id) || !evTalerPages.TryGetValue(Id, out var page))
                return WebPaymentAnswer.Refused(WebPaymentReasons.Gone);

            if (!page.IsKey(Key))
                return WebPaymentAnswer.Refused(WebPaymentReasons.NotYours);

            if (page.StoppedAt.HasValue || EVTalerBackend is not EVTalerStepBackend backend)
                return WebPaymentAnswer.Refused(WebPaymentReasons.NotNow);

            await backend.StopSession(page.SessionId, CancellationToken.None);

            Log.Info($"The EV Taler session at the EVSE {page.EVSEId} of {page.Station} was asked to stop on the page.", "evtaler");

            return EVTalerView(page, now);

        }

        #endregion


        #region (private) EVTalerView(Page, Now)

        /// <summary>
        /// The page session of an EV Taler session, as the page shows it: the
        /// charging point and its price as they were sold, and where the
        /// session stands.
        /// </summary>
        private WebPaymentAnswer EVTalerView(EVTalerPageSession  Page,
                                             DateTimeOffset      Now)
        {

            var json = new JObject(
                           new JProperty("ok",          true),
                           new JProperty("session",     Page.PageSession),
                           new JProperty("state",       "evTaler"),
                           new JProperty("validUntil",  ((Page.SettledAt ?? Now) + KeepSettledEVTalerFor).ToString("o"))
                       );

            foreach (var property in Page.View.Properties())
                if (property.Name is not ("ok" or "session" or "state" or "validUntil"))
                    json.Add(property.Name, property.Value.DeepClone());

            json["evTaler"] = Page.ToJSON(WebPaymentHTTPAPI.DefaultAPIPath.ToString().TrimEnd('/'));

            return new WebPaymentAnswer(true, null, json);

        }

        #endregion

        #region (private) EVTalerPageView(Id, Now)

        /// <summary>
        /// The EV Taler session of the page session, as the page shows it -
        /// null where it has none.
        /// </summary>
        private WebPaymentAnswer? EVTalerPageView(String          Id,
                                                  DateTimeOffset  Now)

            => evTalerPages.TryGetValue(Id, out var page)
                   ? EVTalerView(page, Now)
                   : null;

        #endregion

        #region (private) ReleaseEVTalerEVSE(Page)

        /// <summary>
        /// The EV Taler session stopped: its EVSE is free for the next one.
        /// </summary>
        private void ReleaseEVTalerEVSE(EVTalerPageSession Page)

            => evTalerHeld.TryRemove(new KeyValuePair<(String, UInt16), String>((Page.Station, Page.EVSEId), Page.PageSession));

        #endregion

        #region (private) MakeRoomForEVTalerPages(Now)

        /// <summary>
        /// Let go of the sessions settled long enough ago - and, where there are
        /// still too many, of the oldest settled ones.
        /// </summary>
        private void MakeRoomForEVTalerPages(DateTimeOffset Now)
        {

            foreach (var gone in evTalerPages.Values.Where(page => page.SettledAt + KeepSettledEVTalerFor <= Now).ToArray())
                evTalerPages.TryRemove(gone.PageSession, out _);

            var settled = evTalerPages.Values.Where(page => page.SettledAt.HasValue).OrderBy(page => page.SettledAt).ToArray();

            foreach (var oldest in settled.Take(Math.Max(0, evTalerPages.Count - MaxEVTalerPageSessions + 1)))
                evTalerPages.TryRemove(oldest.PageSession, out _);

        }

        #endregion


        #region (internal static) VerifyEVTalerMeterValue(Value, Key, out Reading, out ErrorResponse)

        /// <summary>
        /// A signed meter value of OCMF, verified by ChargyCore with the key the
        /// roaming network proves for the meter: its meter, and the last reading
        /// of it - "B" of a start value, "E" of an end value.
        /// </summary>
        internal static Boolean VerifyEVTalerMeterValue(EVTalerSignedMeterValue                        Value,
                                                        MeasurementPublicKey                           Key,
                                                        [NotNullWhen(true)]  out EVTalerMeterReading?  Reading,
                                                        [NotNullWhen(false)] out String?               ErrorResponse)
        {

            Reading = null;

            if (!String.Equals(Value.EncodingMethod, "OCMF", StringComparison.OrdinalIgnoreCase))
            {
                ErrorResponse = $"A signed meter value of '{Value.EncodingMethod}' is not read here: OCMF, please!";
                return false;
            }

            if (OCMFOf(Value.SignedMeterData) is not String document)
            {
                ErrorResponse = "The signed meter value holds no OCMF document!";
                return false;
            }

            var (_, verification) = Checked(document, Convert.ToHexString(Key.Key.AsSpan()));

            if (verification != nameof(VerificationResult.ValidSignature))
            {
                ErrorResponse = $"The signed meter value is not verified with the key of the meter: {verification}!";
                return false;
            }

            try
            {

                if (PayloadOf(document) is not String payloadText ||
                    JObject.Parse(payloadText) is not JObject payload)
                {
                    ErrorResponse = "The OCMF document has no payload!";
                    return false;
                }

                var serial   = payload["MS"]?.Value<String>();
                var reading  = (payload["RD"] as JArray)?.OfType<JObject>().LastOrDefault();

                if (String.IsNullOrEmpty(serial) || reading is null)
                {
                    ErrorResponse = "The OCMF document names no meter, or no reading!";
                    return false;
                }

                if (MomentOf(reading["TM"]?.Value<String>()) is not DateTimeOffset at ||
                    reading["RV"]?.Type is not (JTokenType.Float or JTokenType.Integer))
                {
                    ErrorResponse = "The last reading of the OCMF document has no time or no value!";
                    return false;
                }

                var value  = reading["RV"]!.Value<Decimal>();
                var kWh    = (reading["RU"]?.Value<String>() ?? "kWh") switch {
                                 "Wh"  => value / 1000m,
                                 _     => value
                             };

                Reading        = new EVTalerMeterReading(serial, at, kWh);
                ErrorResponse  = null;
                return true;

            }
            catch (Exception e)
            {
                ErrorResponse = $"The OCMF document could not be read: {e.Message}";
                return false;
            }

        }

        #endregion

    }

}
