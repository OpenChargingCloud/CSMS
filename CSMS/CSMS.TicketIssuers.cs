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
using System.Globalization;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.ChargingTickets;
using cloud.charging.open.CSMS.OCPI;

using OCPPv1_6       = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv1_6_CS    = cloud.charging.open.protocols.OCPPv1_6.CS;
using OCPPv2_1       = cloud.charging.open.protocols.OCPPv2_1;
using OCPPv2_1_CSMS  = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The ticket issuers and the status lists of the EMSPs, for the stations
    /// that start on a ticket by themselves - white paper "Charging Tickets",
    /// sections 10.2, 10.3, 10.4 and 10.11.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>From the EMSPs.</b> Every EMSP this operator is peered with over OCPI
    /// 2.3.0 is asked at its own HTTP API, beside OCPI - GET
    /// /api/v1/tickets/issuers and GET /api/v1/tickets/status, at the base of
    /// its versions URL (see OCPIv2_3_0.TicketAPIURLOf) -, and asked again
    /// within a quarter of the status lifetime it names, or of an hour where it
    /// names none; where it is not reached, again as a charge detail record is
    /// sent again. Its issuers are taken only where it names itself as its
    /// party of OCPI: whether they are the EMSP's, this operator learns from
    /// the peering, not from the EMSP alone. An issuer whose certificate is
    /// over is left out. The status list goes on as the bytes the EMSP signed:
    /// its signature is the station's to check.
    /// </para>
    /// <para>
    /// <b>To the stations.</b> A station of OCPP 2.1 or 1.6 is given them with
    /// SetTicketIssuers and SetTicketStatus - the issuers first, which the
    /// list is checked by - when it registers, and every station connected
    /// whenever they change; and where it did not take them, with the next
    /// time the EMSP is asked. An EMSP that is no longer a roaming partner is
    /// taken away: its stations are told it has no issuers left, and start on
    /// no ticket of it by themselves any more.
    /// </para>
    /// <para>
    /// What was taken from the EMSPs is kept beside the configuration file: a
    /// station that registers after a restart is given it, though an EMSP is
    /// not reached.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// The file the ticket issuers and status lists of the EMSPs are kept
        /// in, in the directory of the charging tickets.
        /// </summary>
        public const String  TicketIssuersFileName  = "ticket-issuers.json";

        /// <summary>
        /// How long after the start the EMSPs are first asked: once the
        /// roaming partners are reached. What was kept is given before.
        /// </summary>
        public static readonly TimeSpan  TicketIssuersFirstFetch       = TimeSpan.FromMinutes(1);

        /// <summary>
        /// How often an EMSP is asked where it names no status lifetime.
        /// </summary>
        public static readonly TimeSpan  TicketIssuersDefaultPeriod    = TimeSpan.FromHours(1);

        /// <summary>
        /// An EMSP is asked at least this long after the last time...
        /// </summary>
        public static readonly TimeSpan  TicketIssuersMinimumPeriod    = TimeSpan.FromMinutes(5);

        /// <summary>
        /// ... and at most this long.
        /// </summary>
        public static readonly TimeSpan  TicketIssuersMaximumPeriod    = TimeSpan.FromHours(6);

        /// <summary>
        /// How large a status list may be: some 17 bytes for each ticket taken
        /// back, and ten thousand of them some 170 KB.
        /// </summary>
        public const Int64   TicketStatusMaximumSize  = 8 * 1024 * 1024;

        /// <summary>
        /// How long a station is waited for to take the issuers or a list.
        /// </summary>
        public static readonly TimeSpan  TicketIssuersRequestTimeout   = TimeSpan.FromSeconds(30);

        private readonly Dictionary<String, EMSPTicketKeys>  ticketKeys       = new (StringComparer.OrdinalIgnoreCase);
        private readonly Object                              ticketKeysLock   = new ();
        private          EMSPTicketKeysStore?                ticketKeysStore;
        private          ITimer?                             ticketKeysTimer;
        private          Int32                               ticketKeysFetching;

        /// <summary>
        /// What each station was given of each EMSP since it last registered:
        /// the hash of the issuers, and of the status list.
        /// </summary>
        private readonly ConcurrentDictionary<(String Station, String EMSP), (String? Issuers, String? Status)>  ticketKeysGiven  = new ();

        #endregion

        #region Properties

        /// <summary>
        /// What this CSMS holds of the EMSPs' tickets for its stations.
        /// </summary>
        public IReadOnlyList<EMSPTicketKeys> TicketIssuers
        {
            get
            {
                lock (ticketKeysLock)
                    return [.. ticketKeys.Values.OrderBy(keys => keys.EMSP, StringComparer.Ordinal)];
            }
        }

        #endregion


        #region (private) BuildTicketIssuers()

        /// <summary>
        /// Read what was kept, and give it to every station that registers.
        /// </summary>
        private void BuildTicketIssuers()
        {

            ticketKeysStore = new EMSPTicketKeysStore(Path.Combine(Path.GetDirectoryName(ConfigFile.Path) ?? ".", ChargingTicketsDirectoryName, TicketIssuersFileName));
            ticketKeysStore.OnProblem += problem => Log.Warning(problem, "tickets", "store");

            var now = TimeProvider.GetUtcNow();

            foreach (var kept in ticketKeysStore.Load())
            {
                kept.NextFetch = now;
                ticketKeys[kept.EMSP] = kept;
            }

            // A station that registers may have forgotten what it was given: it
            // is given everything again.
            csms01.OCPP.OUT.OnBootNotificationResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (response.Status == OCPPv2_1.RegistrationStatus.Accepted)
                    GiveTicketIssuersAfterRegistering(request.NetworkPath.Source.ToString());

                return Task.CompletedTask;

            };

            csms16.OCPP.OUT.OnBootNotificationResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (response.Status == OCPPv1_6.RegistrationStatus.Accepted)
                    GiveTicketIssuersAfterRegistering(request.NetworkPath.Source.ToString());

                return Task.CompletedTask;

            };

        }

        #endregion

        #region (private) StartTicketIssuers() / StopTicketIssuers()

        /// <summary>
        /// Ask the EMSPs, from shortly after the start on.
        /// </summary>
        private void StartTicketIssuers()
        {
            ticketKeysTimer ??= TimeProvider.CreateTimer(_ => _ = FetchTicketIssuers(), null, TicketIssuersFirstFetch, TicketSweepPeriod);
        }

        /// <summary>
        /// Stop asking, and write down what is held.
        /// </summary>
        private async Task StopTicketIssuers()
        {

            if (ticketKeysTimer is not null)
            {
                await ticketKeysTimer.DisposeAsync();
                ticketKeysTimer = null;
            }

            lock (ticketKeysLock)
                SaveTicketIssuers();

        }

        #endregion


        #region TicketIssuersJSON()

        /// <summary>
        /// What is held of the EMSPs, as a page shows it: without the
        /// certificates and the lists, and with the stations given them.
        /// </summary>
        public JObject TicketIssuersJSON()

            => new (
                   new JProperty("emsps", new JArray(TicketIssuers.Select(keys => {

                       var json = keys.ToJSON(WithKeys: false);

                       json.Add("stations", new JArray(ticketKeysGiven.
                                                           Where  (given => given.Key.EMSP == keys.EMSP &&
                                                                           given.Value.Issuers == keys.IssuersHash).
                                                           Select (given => new JObject(
                                                                               new JProperty("station",  given.Key.Station),
                                                                               new JProperty("status",   keys.StatusHash is not null && given.Value.Status == keys.StatusHash)
                                                                           )).
                                                           OrderBy(given => given.Value<String>("station"), StringComparer.Ordinal)));

                       return json;

                   })))
               );

        #endregion


        #region FetchTicketIssuersNow()

        /// <summary>
        /// Ask every EMSP now, whenever it is due: after an EMSP changed its
        /// issuers or its list, and in the tests - of this library and the
        /// interop tests beside it, which would wait for the timer otherwise.
        /// </summary>
        public Task FetchTicketIssuersNow()
        {

            lock (ticketKeysLock)
                foreach (var keys in ticketKeys.Values)
                    keys.NextFetch = TimeProvider.GetUtcNow();

            return FetchTicketIssuers();

        }

        #endregion

        #region (private) FetchTicketIssuers()

        /// <summary>
        /// Ask the EMSPs that are due, give their stations what changed, and
        /// take away the EMSPs that are no longer roaming partners.
        /// </summary>
        private async Task FetchTicketIssuers()
        {

            if (Interlocked.Exchange(ref ticketKeysFetching, 1) == 1)
                return;

            try
            {

                if (OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault() is not OCPIv2_3_0 version)
                    return;

                var sources  = version.TicketKeySources();
                var now      = TimeProvider.GetUtcNow();

                // The EMSPs no longer peered.
                EMSPTicketKeys[] gone;

                lock (ticketKeysLock)
                {

                    gone = [.. ticketKeys.Values.Where(keys => !sources.Any(source => source.EMSP.Equals(OCPIv2_3_0.EMSPPartyOf(keys.EMSP))))];

                    foreach (var keys in gone)
                        ticketKeys.Remove(keys.EMSP);

                    if (gone.Length > 0)
                        SaveTicketIssuers();

                }

                foreach (var keys in gone)
                {
                    Log.Notice($"{keys.EMSP} is no roaming partner of OCPI 2.3.0 any more: its stations are told it has no ticket issuers left.", "tickets", "issuers");
                    await TakeTicketIssuersAway(keys.EMSP);
                }

                foreach (var (emsp, issuersURL, statusURL) in sources)
                {

                    EMSPTicketKeys? held;

                    lock (ticketKeysLock)
                        held = ticketKeys.Values.FirstOrDefault(keys => emsp.Equals(OCPIv2_3_0.EMSPPartyOf(keys.EMSP)));

                    if (held is not null && held.NextFetch > now)
                        continue;

                    if (await FetchTicketIssuersOf(emsp, issuersURL, statusURL, held) is EMSPTicketKeys keys)
                        await GiveTicketIssuersEverywhere(keys);

                }

            }
            catch (Exception e)
            {
                Log.Warning($"The ticket issuers of the EMSPs could not be asked for: {e.Message}", "tickets", "issuers");
            }
            finally
            {
                Interlocked.Exchange(ref ticketKeysFetching, 0);
            }

        }

        #endregion

        #region (private) FetchTicketIssuersOf(EMSP, IssuersURL, StatusURL, Held)

        /// <summary>
        /// Ask one EMSP for its issuers and its status list: what is held of it
        /// then - updated, or as it was where it was not reached -, or null
        /// where nothing is.
        /// </summary>
        private async Task<EMSPTicketKeys?> FetchTicketIssuersOf(Party_Idv3       EMSP,
                                                                 Uri              IssuersURL,
                                                                 Uri              StatusURL,
                                                                 EMSPTicketKeys?  Held)
        {

            var party = $"{EMSP.CountryCode}*{EMSP.PartyId}";

            String?                   problem    = null;
            String?                   statusWhy  = null;
            String?                   named      = null;
            List<EMSPTicketIssuer>?   issuers    = null;
            TimeSpan?                 lifetime   = null;
            Byte[]?                   status     = null;

            try
            {

                using var http = new HttpClient(NameResolution.HTTPHandler(DNSClient), disposeHandler: true) {
                                     Timeout                       = TicketReportTimeout,
                                     MaxResponseContentBufferSize  = TicketStatusMaximumSize
                                 };

                using (var response = await http.GetAsync(IssuersURL))
                {

                    if (!response.IsSuccessStatusCode)
                        problem = $"{(Int32) response.StatusCode} {response.ReasonPhrase} from {IssuersURL}";

                    else
                    {

                        var json = JObject.Parse(await response.Content.ReadAsStringAsync());

                        named = json["emsp"]?.Value<String>();

                        if (named is null || !EMSP.Equals(OCPIv2_3_0.EMSPPartyOf(named)))
                            problem = $"{IssuersURL} names the EMSP '{named}', not {party}, its party of OCPI: its issuers are not taken";

                        else
                        {

                            var now = TimeProvider.GetUtcNow();

                            issuers = [];

                            foreach (var issuer in (json["issuers"] as JArray ?? []).OfType<JObject>())
                            {

                                if (issuer["algorithm"]?.Value<String>() is not String algorithm || algorithm.Length == 0 ||
                                    issuer["kid"]?.      Value<String>() is not String keyId     || keyId.    Length == 0 ||
                                    issuer["pem"]?.      Value<String>() is not String pem       || pem.      Length == 0)
                                {
                                    Log.Notice($"A ticket issuer of {party} at {IssuersURL} names no algorithm, kid or certificate, and is left out.", "tickets", "issuers");
                                    continue;
                                }

                                DateTimeOffset? notAfter = (issuer["notAfter"] as JValue)?.Value switch {
                                                               DateTimeOffset dto => dto,
                                                               DateTime       dt  => new DateTimeOffset(dt),
                                                               String text when DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var until)
                                                                                  => until,
                                                               _                  => null
                                                           };

                                if (notAfter < now)
                                {
                                    Log.Notice($"The ticket issuer '{keyId}' of {party} is over since {notAfter:o}, and is left out.", "tickets", "issuers");
                                    continue;
                                }

                                issuers.Add(new EMSPTicketIssuer(algorithm, keyId, pem, notAfter));

                            }

                            if (json["statusLifetime"]?.Type == JTokenType.Integer &&
                                json["statusLifetime"]!.Value<Int64>() is var seconds && seconds > 0)
                            {
                                lifetime = TimeSpan.FromSeconds(seconds);
                            }

                        }

                    }

                }

                if (problem is null)
                {

                    using var response = await http.GetAsync(StatusURL);

                    if (!response.IsSuccessStatusCode)
                        statusWhy = $"no status list: {(Int32) response.StatusCode} {response.ReasonPhrase} from {StatusURL}";

                    else
                    {

                        status = await response.Content.ReadAsByteArrayAsync();

                        if (status.Length == 0)
                        {
                            status     = null;
                            statusWhy  = $"no status list: {StatusURL} answered nothing";
                        }

                    }

                }

            }
            catch (Exception e)
            {
                problem = $"{e.Message} ({IssuersURL})";
            }

            var at = TimeProvider.GetUtcNow();

            lock (ticketKeysLock)
            {

                // An EMSP never reached is held all the same: to be asked
                // again later, not every minute, and to show why.
                var keys = Held ?? new EMSPTicketKeys(problem is null && named is not null ? named : party);

                if (problem is not null)
                {

                    keys.Attempts++;
                    keys.Problem    = problem;
                    keys.NextFetch  = at + Min(TicketCDRRetryDelays[Math.Min(keys.Attempts, TicketCDRRetryDelays.Count) - 1], PeriodOf(keys.StatusLifetime));

                    ticketKeys[keys.EMSP] = keys;

                    SaveTicketIssuers();

                }

                else
                {

                    // Kept under the name it was first held by: it is the one
                    // the stations were given.
                    keys.Issuers         = issuers!;
                    keys.StatusLifetime  = lifetime;
                    keys.Status          = status ?? keys.Status;
                    keys.Fetched         = at;
                    keys.Attempts        = 0;
                    keys.Problem         = statusWhy;
                    keys.NextFetch       = at + PeriodOf(lifetime);

                    ticketKeys[keys.EMSP] = keys;

                    SaveTicketIssuers();

                }

                if (problem is not null)
                    Log.Warning($"The ticket issuers of {party} could not be taken, and are asked for again from {keys.NextFetch:o}: {problem}.", "tickets", "issuers");

                else if (Held is null || Held.Fetched is null)
                    Log.Notice($"{keys.EMSP} gives {keys.Issuers.Count} ticket issuer(s){(keys.Status is not null ? $" and a status list of {keys.Status.Length} bytes" : "")}: its stations are given them.", "tickets", "issuers");

                if (problem is null && statusWhy is not null)
                    Log.Notice($"{keys.EMSP} gives {statusWhy}{(keys.Status is not null ? "; its stations keep the one before" : "")}.", "tickets", "issuers");

                return keys.Fetched is not null
                           ? keys
                           : null;

            }

        }

        #endregion

        #region (private static) PeriodOf(StatusLifetime) / Min(A, B)

        /// <summary>
        /// How long after asking an EMSP it is asked again: a quarter of its
        /// status lifetime (section 10.11), within bounds.
        /// </summary>
        private static TimeSpan PeriodOf(TimeSpan? StatusLifetime)
        {

            var period = StatusLifetime is TimeSpan lifetime
                             ? lifetime / 4
                             : TicketIssuersDefaultPeriod;

            return period < TicketIssuersMinimumPeriod ? TicketIssuersMinimumPeriod
                 : period > TicketIssuersMaximumPeriod ? TicketIssuersMaximumPeriod
                 : period;

        }

        private static TimeSpan Min(TimeSpan A, TimeSpan B)
            => A < B ? A : B;

        #endregion

        #region (private) SaveTicketIssuers()

        /// <summary>
        /// Write down what is held; under the lock.
        /// </summary>
        private void SaveTicketIssuers()
            => ticketKeysStore?.Save(ticketKeys.Values);

        #endregion


        #region (private) GiveTicketIssuersAfterRegistering(Station)

        /// <summary>
        /// A station registered: it is given everything again - not in the
        /// handler of its message, which it waits for.
        /// </summary>
        private void GiveTicketIssuersAfterRegistering(String Station)
        {

            foreach (var key in ticketKeysGiven.Keys.Where(key => key.Station == Station).ToArray())
                ticketKeysGiven.TryRemove(key, out _);

            if (!IsAStation(Station))
                return;

            _ = Task.Run(async () => {
                    foreach (var keys in TicketIssuers)
                        await GiveTicketIssuers(Station, keys);
                });

        }

        #endregion

        #region (private) GiveTicketIssuersEverywhere(Keys)

        /// <summary>
        /// Give every station connected what it does not have of an EMSP.
        /// </summary>
        private async Task GiveTicketIssuersEverywhere(EMSPTicketKeys Keys)
        {
            foreach (var station in ConnectedStations.Where(IsAStation))
                await GiveTicketIssuers(station, Keys);
        }

        #endregion

        #region GiveTicketIssuers(Station, Keys)

        /// <summary>
        /// Give a station the issuers of an EMSP, and then its status list,
        /// where it was not given them since it registered - and whether it
        /// has them now.
        /// </summary>
        internal async Task<Boolean> GiveTicketIssuers(String          Station,
                                                       EMSPTicketKeys  Keys)
        {

            // Nothing to give of an EMSP never reached.
            if (Keys.Fetched is null || !IsConnected(Station) || !NetworkingNode_Id.TryParse(Station, out var stationId))
                return false;

            var key            = (Station, Keys.EMSP);
            var issuersHash    = Keys.IssuersHash;
            var statusHash     = Keys.StatusHash;
            var given          = ticketKeysGiven.TryGetValue(key, out var was) ? was : (null, null);

            if (given.Issuers != issuersHash)
            {

                var refused = await SetTicketIssuersAt(stationId, Keys.EMSP, Keys.Issuers);

                if (refused is not null)
                {
                    Log.Notice($"'{Station}' did not take the {Keys.Issuers.Count} ticket issuer(s) of {Keys.EMSP}: {refused}. It is given them again when {Keys.EMSP} is next asked.", "tickets", "issuers", "ocpp");
                    return false;
                }

                given = (issuersHash, null);
                ticketKeysGiven[key] = given;

                Log.Info($"'{Station}' took the {Keys.Issuers.Count} ticket issuer(s) of {Keys.EMSP}.", "tickets", "issuers", "ocpp");

            }

            if (Keys.Status is not null && given.Status != statusHash)
            {

                var refused = await SetTicketStatusAt(stationId, Keys.EMSP, Keys.Status);

                if (refused is not null)
                {
                    Log.Notice($"'{Station}' did not take the status list of {Keys.EMSP}: {refused}. It is given it again when {Keys.EMSP} is next asked.", "tickets", "issuers", "ocpp");
                    return false;
                }

                ticketKeysGiven[key] = (issuersHash, statusHash);

                Log.Info($"'{Station}' took the status list of {Keys.EMSP}.", "tickets", "issuers", "ocpp");

            }

            return true;

        }

        #endregion

        #region (private) TakeTicketIssuersAway(EMSP)

        /// <summary>
        /// Tell every station connected that was given the issuers of an EMSP
        /// that it has none left.
        /// </summary>
        private async Task TakeTicketIssuersAway(String EMSP)
        {

            foreach (var key in ticketKeysGiven.Keys.Where(key => key.EMSP == EMSP).ToArray())
            {

                ticketKeysGiven.TryRemove(key, out _);

                if (!IsConnected(key.Station) || !NetworkingNode_Id.TryParse(key.Station, out var stationId))
                    continue;

                if (await SetTicketIssuersAt(stationId, EMSP, []) is String refused)
                    Log.Notice($"'{key.Station}' was not told that {EMSP} has no ticket issuers left: {refused}.", "tickets", "issuers", "ocpp");

            }

        }

        #endregion

        #region (private) SetTicketIssuersAt(Station, EMSP, Issuers) / SetTicketStatusAt(Station, EMSP, Status)

        /// <summary>
        /// A SetTicketIssuers to a station, of OCPP 2.1 or 1.6: why it did not
        /// take them, or null where it did.
        /// </summary>
        private async Task<String?> SetTicketIssuersAt(NetworkingNode_Id                Station,
                                                       String                           EMSP,
                                                       IEnumerable<EMSPTicketIssuer>    Issuers)
        {

            try
            {

                if (SpeaksOCPP16(Station))
                {

                    var response = await csms16.OCPP.OUT.SetTicketIssuers(
                                             new OCPPv1_6_CS.SetTicketIssuersRequest(
                                                 SourceRouting.To(Station),
                                                 EMSP,
                                                 [.. Issuers.Select(issuer => new OCPPv1_6.TicketIssuer(issuer.Algorithm, issuer.KeyId, issuer.PEM))],
                                                 RequestTimeout:  TicketIssuersRequestTimeout,
                                                 NetworkPath:     FromThisCSMS
                                             )
                                         );

                    return response.Result.ResultCode != OCPPResultCode.OK
                               ? WhyNot(response.Result)
                               : response.Status != OCPPv1_6.GenericStatus.Accepted
                                     ? response.Status + (response.StatusInfo?.ReasonCode is String reason ? $" ({reason})" : "")
                                     : null;

                }

                else
                {

                    var response = await csms01.OCPP.OUT.SetTicketIssuers(
                                             new OCPPv2_1_CSMS.SetTicketIssuersRequest(
                                                 SourceRouting.To(Station),
                                                 EMSP,
                                                 [.. Issuers.Select(issuer => new OCPPv2_1.TicketIssuer(issuer.Algorithm, issuer.KeyId, issuer.PEM))],
                                                 RequestTimeout:  TicketIssuersRequestTimeout,
                                                 NetworkPath:     FromThisCSMS
                                             )
                                         );

                    return response.Result.ResultCode != OCPPResultCode.OK
                               ? WhyNot(response.Result)
                               : response.Status != OCPPv2_1.GenericStatus.Accepted
                                     ? response.Status + (response.StatusInfo?.ReasonCode.ToString() is String reason ? $" ({reason})" : "")
                                     : null;

                }

            }
            catch (Exception e)
            {
                return e.Message;
            }

        }

        /// <summary>
        /// A SetTicketStatus to a station, of OCPP 2.1 or 1.6: why it did not
        /// take it, or null where it did.
        /// </summary>
        private async Task<String?> SetTicketStatusAt(NetworkingNode_Id  Station,
                                                      String             EMSP,
                                                      Byte[]             Status)
        {

            try
            {

                if (SpeaksOCPP16(Station))
                {

                    var response = await csms16.OCPP.OUT.SetTicketStatus(
                                             new OCPPv1_6_CS.SetTicketStatusRequest(
                                                 SourceRouting.To(Station),
                                                 EMSP,
                                                 Status,
                                                 RequestTimeout:  TicketIssuersRequestTimeout,
                                                 NetworkPath:     FromThisCSMS
                                             )
                                         );

                    return response.Result.ResultCode != OCPPResultCode.OK
                               ? WhyNot(response.Result)
                               : response.Status != OCPPv1_6.GenericStatus.Accepted
                                     ? response.Status + (response.StatusInfo?.ReasonCode is String reason ? $" ({reason})" : "")
                                     : null;

                }

                else
                {

                    var response = await csms01.OCPP.OUT.SetTicketStatus(
                                             new OCPPv2_1_CSMS.SetTicketStatusRequest(
                                                 SourceRouting.To(Station),
                                                 EMSP,
                                                 Status,
                                                 RequestTimeout:  TicketIssuersRequestTimeout,
                                                 NetworkPath:     FromThisCSMS
                                             )
                                         );

                    return response.Result.ResultCode != OCPPResultCode.OK
                               ? WhyNot(response.Result)
                               : response.Status != OCPPv2_1.GenericStatus.Accepted
                                     ? response.Status + (response.StatusInfo?.ReasonCode.ToString() is String reason ? $" ({reason})" : "")
                                     : null;

                }

            }
            catch (Exception e)
            {
                return e.Message;
            }

        }

        #endregion

    }

}
