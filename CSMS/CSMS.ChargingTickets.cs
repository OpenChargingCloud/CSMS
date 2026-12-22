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

using System.Text;
using System.Collections.Concurrent;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.CSMS.ChargingTickets;
using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.WebPayments;

using OCPPv1_6 = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv2_1 = cloud.charging.open.protocols.OCPPv2_1;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// A ticket started on twice, as this CSMS saw it: the ticket, the EMSP
    /// that issued it, and every transaction it was started with.
    /// </summary>
    /// <param name="TicketId">The full id of the ticket.</param>
    /// <param name="EMSP">The EMSP that issued it, as the stations named it: "DE*GDF"; null where none did.</param>
    /// <param name="Uses">The transactions, in the order this CSMS heard of them.</param>
    public sealed record TicketUsedTwice(String                    TicketId,
                                         String?                   EMSP,
                                         IReadOnlyList<TicketUse>  Uses)
    {

        /// <summary>
        /// How it is shown on a page and told to an EMSP: the ticket, and each
        /// transaction with where and when - not the evidence, which the EMSP
        /// issued itself.
        /// </summary>
        public JObject ToJSON()

            => new (
                   new JProperty("ticketId",  TicketId),
                   new JProperty("emsp",      EMSP),
                   new JProperty("uses",      new JArray(Uses.Select(use => use.ToJSON(WithEvidence: false))))
               );

    }


    /// <summary>
    /// The charging tickets of the EMSPs, as the charging stations of this
    /// CSMS report them - white paper "Charging Tickets" 0.4, sections 10.9
    /// and 10.11: every transaction started with a ticket is kept, a ticket
    /// started on twice is said, and every transaction that ended is a charge
    /// detail record of OCPI for the EMSP that issued the ticket.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A station checks a ticket by itself, offline, and starts on it: this
    /// CSMS hears of it once the station is online again, from the
    /// TransactionEvent of OCPP 2.1 - the idToken of the type ChargingTicket,
    /// the EMSP in its additionalInfo, the ticket and the start request in its
    /// customData - or from the StartTransaction of OCPP 1.6, whose idTag
    /// names the EMSP and the ticket in full, "DE*GDF*" and the 32 characters
    /// of its id - longer than OCPP 1.6 allows, on purpose -, or is the first
    /// 20 characters of the ticket's id; the evidence in its customData, which
    /// OCPP 1.6 does not know either.
    /// </para>
    /// <para>
    /// A station of OCPP 1.6 asks this CSMS of the idTag that names a ticket in
    /// full as of any card: it is accepted where no roaming partner took it as
    /// its card - the station checked the ticket, and this CSMS has nothing to
    /// check it with -, but turned away ("Blocked") where the station asks
    /// before it starts and the ticket was started on already; and never for
    /// longer than the answer, so that the station asks again. A
    /// StartTransaction with it is accepted whatever: the station started on
    /// it already.
    /// </para>
    /// <para>
    /// One ticket, one charge: a station does not start on a ticket twice. Two
    /// stations, both offline, may - each not knowing of the other -, and only
    /// where the ticket's key was copied, as the app never starts twice. This
    /// CSMS knows it when the second station reports, before the EMSP holds
    /// two charge detail records of one ticket: it says so in the log, tells
    /// the EMSP that issued it (see OCPIv2_3_0.TicketUsedTwiceReport) - again
    /// with every further start of it -, and hands it to whoever listens to
    /// <see cref="OnTicketUsedTwice"/>. The EMSP pays both, as the ticket
    /// promised; both are sent to it.
    /// </para>
    /// <para>
    /// An idTag of OCPP 1.6 of 20 hexadecimal characters may be a card's UID
    /// of ten bytes as well: it counts as a ticket only where the full id of a
    /// ticket this CSMS knows begins with it - before or after - and not where
    /// the station's card was accepted as a token of a roaming partner.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// The directory, beside the configuration file, the uses of the
        /// charging tickets are kept in.
        /// </summary>
        public const String  ChargingTicketsDirectoryName  = "charging-tickets";

        /// <summary>
        /// The file of the uses, in that directory.
        /// </summary>
        public const String  TicketUsesFileName            = "ticket-uses.json";

        /// <summary>
        /// How long a use is kept after its transaction ended: longer than any
        /// ticket is good, so that a second start of it is still known when
        /// the station that made it was offline for long.
        /// </summary>
        public static readonly TimeSpan  KeepTicketUsesFor     = TimeSpan.FromDays(90);

        /// <summary>
        /// How long a use whose transaction never says it ended is kept.
        /// </summary>
        public static readonly TimeSpan  KeepOpenTicketUsesFor = TimeSpan.FromDays(30);

        /// <summary>
        /// How often the charge detail records an EMSP has not taken yet are
        /// looked at.
        /// </summary>
        public static readonly TimeSpan  TicketSweepPeriod     = TimeSpan.FromMinutes(1);

        /// <summary>
        /// How long an EMSP is waited for to take a report of a ticket started
        /// on twice.
        /// </summary>
        public static readonly TimeSpan  TicketReportTimeout   = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long after an attempt an EMSP that did not take a charge detail
        /// record - or a report of a ticket started on twice - is sent it
        /// again: the last one from then on.
        /// </summary>
        public static readonly IReadOnlyList<TimeSpan>  TicketCDRRetryDelays = [
            TimeSpan.FromMinutes(1),
            TimeSpan.FromMinutes(5),
            TimeSpan.FromMinutes(30),
            TimeSpan.FromHours(2),
            TimeSpan.FromHours(6)
        ];

        /// <summary>
        /// How long a StartTransaction of OCPP 1.6 accepted as a charging
        /// ticket's is remembered as such until it is answered: for longer than
        /// a station takes to read the answer.
        /// </summary>
        private static readonly TimeSpan  TicketStartsKeptFor16  = TimeSpan.FromMinutes(10);

        private readonly Dictionary<String, TicketUse>  ticketUses     = [];
        private readonly ConcurrentDictionary<String, DateTimeOffset>  ticketStarts16  = new();
        private readonly Object                         ticketLock     = new();
        private          TicketUseStore?                ticketStore;
        private          ITimer?                        ticketSweep;
        private          Int32                          ticketSweeping;

        #endregion

        #region Events

        /// <summary>
        /// A ticket was started on twice: once, when this CSMS first knows it,
        /// and again with every further start of it.
        /// </summary>
        public event Func<TicketUsedTwice, Task>?  OnTicketUsedTwice;

        #endregion


        #region (private) BuildChargingTickets()

        /// <summary>
        /// Read the uses kept, and follow the transactions of the stations -
        /// once they were answered, as the StatusNotifications are, and for
        /// the same reason: one a station sent in the name of another is
        /// dropped before then.
        /// </summary>
        private void BuildChargingTickets()
        {

            ticketStore = new TicketUseStore(Path.Combine(Path.GetDirectoryName(ConfigFile.Path) ?? ".", ChargingTicketsDirectoryName, TicketUsesFileName));
            ticketStore.OnProblem += problem => Log.Warning(problem, "tickets", "store");

            foreach (var kept in ticketStore.Load())
                ticketUses[kept.Key] = kept;

            csms01.OCPP.OUT.OnTransactionEventResponseSent  += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken)
                => TicketTransactionEvent(request);

            csms16.OCPP.OUT.OnStartTransactionResponseSent  += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken)
                => TicketStartTransaction16(request, response);

            csms16.OCPP.OUT.OnStopTransactionResponseSent   += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken)
                => TicketStopTransaction16(request);

            // What the stations check a ticket by: see CSMS.TicketIssuers.cs.
            BuildTicketIssuers();

        }

        #endregion

        #region (private) StartChargingTickets() / StopChargingTickets()

        /// <summary>
        /// Send again what the EMSPs did not take, from now on.
        /// </summary>
        private void StartChargingTickets()
        {
            ticketSweep ??= TimeProvider.CreateTimer(_ => _ = SweepTicketUses(), null, TicketSweepPeriod, TicketSweepPeriod);
            StartTicketIssuers();
        }

        /// <summary>
        /// Stop sending, and write the uses down.
        /// </summary>
        private async Task StopChargingTickets()
        {

            if (ticketSweep is not null)
            {
                await ticketSweep.DisposeAsync();
                ticketSweep = null;
            }

            lock (ticketLock)
                SaveTicketUses();

            await StopTicketIssuers();

        }

        #endregion


        #region TicketUses / TicketUseOf(Station, TransactionId)

        /// <summary>
        /// Every transaction started with a ticket this CSMS knows of, in the
        /// order it heard of them - those of OCPP 1.6 only where they are known
        /// to be of a ticket.
        /// </summary>
        public IReadOnlyList<TicketUse> TicketUses
        {
            get
            {
                lock (ticketLock)
                {

                    var known = KnownTickets();

                    return [.. ticketUses.Values.Where(use => known.Contains(use.ShortId)).OrderBy(use => use.Seen)];

                }
            }
        }

        /// <summary>
        /// The use of a ticket by a transaction of a station, or null.
        /// </summary>
        public TicketUse? TicketUseOf(String  Station,
                                      String  TransactionId)
        {
            lock (ticketLock)
                return ticketUses.TryGetValue(TicketUse.KeyOf(Station, TransactionId), out var use) && IsATicket(use)
                           ? use
                           : null;
        }

        #endregion

        #region TicketsUsedTwice

        /// <summary>
        /// Every ticket started on in more than one transaction.
        /// </summary>
        public IReadOnlyList<TicketUsedTwice> TicketsUsedTwice
        {
            get
            {
                lock (ticketLock)
                    return [.. ticketUses.Values.
                                   GroupBy(use => use.ShortId).
                                   Select (group => UsedTwiceOf(group)).
                                   OfType<TicketUsedTwice>().
                                   OrderBy(twice => twice.Uses[0].Seen)];
            }
        }

        #endregion

        #region TicketUsesJSON(OnlyTwice)

        /// <summary>
        /// The uses as a page reads them: every one, or only those of tickets
        /// started on twice - without the evidence, which is in each use's own.
        /// </summary>
        public JObject TicketUsesJSON(Boolean OnlyTwice = false)

            => OnlyTwice

                   ? new (
                         new JProperty("usedTwice",  new JArray(TicketsUsedTwice.Select(twice => twice.ToJSON())))
                     )

                   : new (
                         new JProperty("uses",       new JArray(TicketUses.Select(use => use.ToJSON(WithEvidence: false)))),
                         new JProperty("usedTwice",  TicketsUsedTwice.Count)
                     );

        #endregion


        #region (private) KnownTickets()

        /// <summary>
        /// The first 20 characters of every ticket a use came with the full
        /// id of; under the lock.
        /// </summary>
        private HashSet<String> KnownTickets()

            => [.. ticketUses.Values.Where(use => use.HasFullId).Select(use => use.ShortId)];

        #endregion

        #region (private) IsATicket(Use)

        /// <summary>
        /// Whether a use is of a ticket: started with the full id of one, or -
        /// in OCPP 1.6 - with the first 20 characters of a full id this CSMS
        /// knows. Under the lock.
        /// </summary>
        private Boolean IsATicket(TicketUse Use)

            => Use.HasFullId ||
               FullIdOf(Use.ShortId) is not null;

        #endregion

        #region (private) FullIdOf(ShortId) / EMSPOf(ShortId)

        /// <summary>
        /// The full id of the ticket whose id begins with the given 20
        /// characters, where a use of it came with one; under the lock.
        /// </summary>
        private String? FullIdOf(String ShortId)

            => ticketUses.Values.FirstOrDefault(use => use.HasFullId && use.ShortId == ShortId)?.IdToken;

        /// <summary>
        /// The EMSP of that ticket, where a station named it; under the lock.
        /// </summary>
        private String? EMSPOf(String ShortId)

            => ticketUses.Values.FirstOrDefault(use => use.ShortId == ShortId && use.EMSP is not null)?.EMSP;

        #endregion

        #region (private) UsedTwiceOf(ShortId) / UsedTwiceOf(Uses)

        /// <summary>
        /// The ticket of the given 20 characters as started on twice, or null
        /// where it was not; under the lock.
        /// </summary>
        private TicketUsedTwice? UsedTwiceOf(String ShortId)

            => UsedTwiceOf(ticketUses.Values.Where(use => use.ShortId == ShortId));

        /// <summary>
        /// The uses of one ticket as started on twice, or null where they are
        /// fewer than two, or none came with the full id of the ticket.
        /// </summary>
        private static TicketUsedTwice? UsedTwiceOf(IEnumerable<TicketUse> Uses)
        {

            var uses   = Uses.OrderBy(use => use.Seen).ToArray();
            var fullId = uses.FirstOrDefault(use => use.HasFullId)?.IdToken;

            return uses.Length > 1 && fullId is not null
                       ? new TicketUsedTwice(fullId, uses.FirstOrDefault(use => use.EMSP is not null)?.EMSP, uses)
                       : null;

        }

        #endregion


        #region (private) TicketTransactionEvent(Request)

        /// <summary>
        /// A TransactionEvent of OCPP 2.1: where it is of a transaction started
        /// with a ticket, kept - and where it ends one, the charge detail
        /// record made and sent.
        /// </summary>
        private async Task TicketTransactionEvent(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Request.TransactionInfo.Id.ToString();
            var key            = TicketUse.KeyOf(station, transactionId);

            TicketUsedTwice?  twice    = null;
            TicketUse?        ended    = null;
            TicketUse?        keyless  = null;

            lock (ticketLock)
            {

                if (!ticketUses.TryGetValue(key, out var use))
                {

                    // Only a transaction whose idToken is a ticket's.
                    if (Request.IdToken is not { } idToken ||
                        idToken.Type != OCPPv2_1.IdTokenType.ChargingTicket)
                    {
                        return;
                    }

                    var ticketId = idToken.Value.ToLowerInvariant();

                    if (!TicketIds.IsFull(ticketId))
                    {
                        Log.Warning($"The transaction '{transactionId}' of '{station}' was started with a charging ticket whose id is no ticket's - 32 hexadecimal characters -, and is not kept as one.", "tickets", "station");
                        return;
                    }

                    use = new TicketUse(
                              station,
                              transactionId,
                              "ocpp2.1",
                              ticketId,
                              TimeProvider.GetUtcNow(),
                              Request.Timestamp
                          ) {
                              EMSP     = idToken.AdditionalInfos.FirstOrDefault(info => info.Type == "EMSP")?.AdditionalIdToken,
                              Offline  = Request.Offline ?? false
                          };

                    ticketUses[key] = use;

                    Log.Notice($"The transaction '{transactionId}' of '{station}' was started with the charging ticket {TicketIds.Masked(ticketId)} of {use.EMSP ?? "an EMSP the station did not name"}{(use.Offline ? ", offline" : "")}.", "tickets", "station");

                    twice = NewUseOf(use);

                }

                // What an event says of the transaction, from the first on: a
                // station names its EVSE, the EMSP and the evidence once.
                if (Request.EVSE is { } evse)
                {

                    if (use.EVSEId is null && UInt16.TryParse(evse.Id.ToString(), out var evseId) && evseId > 0)
                        use.EVSEId = evseId;

                    if (use.ConnectorId is null && evse.ConnectorId is { } connector && Byte.TryParse(connector.ToString(), out var connectorId) && connectorId > 0)
                        use.ConnectorId = connectorId;

                }

                if (use.Evidence is null && Request.CustomData is { Count: > 0 } customData)
                    use.Evidence = (JObject) customData.DeepClone();

                if (use.Limits is null && Request.TransactionInfo.TransactionLimits is { } limits)
                    use.Limits = limits.ToJSON();

                if (Request.EventType == OCPPv2_1.TransactionEvents.Started)
                    use.Started = Request.Timestamp;

                foreach (var (at, reading) in EnergyReadingsOf(Request))
                {

                    use.MeterStartWh ??= reading;

                    if (reading >= use.MeterStartWh.Value && reading > (use.MeterStopWh ?? Decimal.MinValue))
                        use.MeterStopWh = reading;

                    use.AddSample(new ChargeSample(at, Math.Max(0, reading - use.MeterStartWh.Value), null));

                }

                if (ChargingOf(Request) is Boolean charging)
                    use.AddSample(new ChargeSample(Request.Timestamp, use.EnergyWh, charging));

                // What its meter signed, and where it read at a change of the
                // tariff: the cuts of the charging periods of its record.
                KeepSigned     (use,               Request.MeterValues);
                TariffChangedAt(use.TariffChanges, Request);

                if (Request.EventType == OCPPv2_1.TransactionEvents.Ended && use.Ended is null)
                {

                    use.Ended          = Request.Timestamp;
                    use.StoppedReason  = Request.TransactionInfo.StoppedReason?.ToString();

                    // Signed without its key: its record made once it was
                    // asked for - see CSMS.MeterKeys.cs.
                    if (NeedsTheMetersKey(use))
                    {
                        usesAwaitingTheKey.Add(use.Key);
                        keyless = use;
                    }
                    else
                        ended = use;

                }

                SaveTicketUses();

            }

            if (twice is not null)
                await SayUsedTwice(twice);

            // Not awaited: the station's answer comes over the connection
            // whose message is being handled here.
            if (keyless is not null)
                _ = Task.Run(() => EndWithTheMetersKey(keyless, IsATicket: true, OCPP16: false));

            if (ended is not null)
                await EndOfATicketUse(ended);

        }

        #endregion

        #region (private) TicketIdTagInfo16(Station, EMSP, TicketId, What, ForAStart)

        /// <summary>
        /// What a station of OCPP 1.6 is told of an idTag that names a charging
        /// ticket in full, which no roaming partner took as its card: accepted
        /// - the station checked the ticket, and started on it, or will -, but
        /// turned away where it asks before it starts and the ticket was
        /// started on already: elsewhere, or here and ended. A transaction of
        /// this station with it that did not end is the one the ticket is shown
        /// again to stop. Never kept in the station's cache.
        /// </summary>
        private OCPPv1_6.IdTagInfo TicketIdTagInfo16(String   Station,
                                                     String   EMSP,
                                                     String   TicketId,
                                                     String   What,
                                                     Boolean  ForAStart)
        {

            var shortId  = TicketIds.ShortOf(TicketId);
            var now      = TimeProvider.GetUtcNow();

            String[] startedIn;

            lock (ticketLock)
                startedIn = [.. ticketUses.Values.
                                    Where  (use => use.ShortId == shortId &&
                                                   !(use.Station == Station && use.Ended is null)).
                                    OrderBy(use => use.Seen).
                                    Select (use => use.Key)];

            if (!ForAStart && startedIn.Length > 0)
            {

                Log.Warning($"The charging ticket {TicketIds.Masked(TicketId)} of {EMSP} at '{Station}' was turned away: it was started on already, in {String.Join(", ", startedIn)}.",
                            "tickets", "authorization", "station");

                return new OCPPv1_6.IdTagInfo(
                           Status:      OCPPv1_6.AuthorizationStatus.Blocked,
                           ExpiryDate:  now
                       );

            }

            Log.Info($"The charging ticket {TicketIds.Masked(TicketId)} of {EMSP} at '{Station}' was accepted{What}" +
                     (startedIn.Length > 0 ? $", started on already in {String.Join(", ", startedIn)}" : "") + ".",
                     "tickets", "authorization", "station");

            return new OCPPv1_6.IdTagInfo(
                       Status:      OCPPv1_6.AuthorizationStatus.Accepted,
                       ExpiryDate:  now
                   );

        }

        #endregion

        #region (private) StartedWithATicket16(Station, TransactionId)

        /// <summary>
        /// A StartTransaction of OCPP 1.6 accepted as a charging ticket's - not
        /// as a partner's card -, remembered until it is answered.
        /// </summary>
        private void StartedWithATicket16(String  Station,
                                          String  TransactionId)
        {

            var now = TimeProvider.GetUtcNow();

            // Those whose answer was never sent - the station went - are let go.
            foreach (var old in ticketStarts16.Where(start => now - start.Value > TicketStartsKeptFor16).ToArray())
                ticketStarts16.TryRemove(old.Key, out _);

            ticketStarts16[TicketUse.KeyOf(Station, TransactionId)] = now;

        }

        #endregion

        #region (private) TicketStartTransaction16(Request, Response)

        /// <summary>
        /// A StartTransaction of OCPP 1.6 that may be of a charging ticket: with
        /// an idTag that names it in full, where it was accepted as a ticket's,
        /// or with the first 20 characters of its id - kept, and a ticket's
        /// where a full id this CSMS knows begins with it.
        /// </summary>
        private async Task TicketStartTransaction16(OCPPv1_6.CP.StartTransactionRequest   Request,
                                                    OCPPv1_6.CS.StartTransactionResponse  Response)
        {

            var idTag          = Request.IdTag.ToString();
            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Response.TransactionId.ToString();
            var key            = TicketUse.KeyOf(station, transactionId);

            var     ticketId   = idTag;
            String? emsp       = null;

            if (TicketIds.TryParseIdTag16(idTag, out var namedEMSP, out var fullId))
            {

                // Only where it was accepted as a ticket's, not as a partner's card.
                if (!ticketStarts16.TryRemove(key, out _))
                    return;

                ticketId  = fullId;
                emsp      = namedEMSP;

            }

            // A card of a roaming partner is no ticket, whatever it looks like.
            else if (!TicketIds.IsShort(idTag) ||
                     Response.IdTagInfo.Status == OCPPv1_6.AuthorizationStatus.Accepted)
            {
                return;
            }

            TicketUsedTwice? twice = null;

            lock (ticketLock)
            {

                if (ticketUses.ContainsKey(key))
                    return;

                var use = new TicketUse(
                              station,
                              transactionId,
                              "ocpp1.6",
                              ticketId,
                              TimeProvider.GetUtcNow(),
                              Request.StartTimestamp
                          ) {
                              EMSP          = emsp,
                              MeterStartWh  = Request.MeterStart.Value,
                              MeterStopWh   = Request.MeterStart.Value
                          };

                // The evidence - the ticket, the start request, the limits -
                // where OCPP 2.1 has it: in the customData of the start, which
                // OCPP 1.6 does not know (section 10.11).
                if (Request.CustomData is { Count: > 0 } customData)
                    use.Evidence = (JObject) customData.DeepClone();

                if (Request.ConnectorId.Value is > 0 and <= UInt16.MaxValue)
                {
                    use.EVSEId       = (UInt16) Request.ConnectorId.Value;
                    use.ConnectorId  = 1;
                }

                use.AddSample(new ChargeSample(Request.StartTimestamp, 0, null));

                ticketUses[key] = use;

                if (IsATicket(use))
                {
                    use.EMSP ??= EMSPOf(use.ShortId);
                    Log.Notice($"The transaction '{transactionId}' of '{station}' (OCPP 1.6) was started with the charging ticket {TicketIds.Masked(ticketId)} of {use.EMSP ?? "an EMSP no station named"}.", "tickets", "station");
                }

                twice = NewUseOf(use);

                SaveTicketUses();

            }

            if (twice is not null)
                await SayUsedTwice(twice);

        }

        #endregion

        #region (private) TicketStopTransaction16(Request)

        /// <summary>
        /// A StopTransaction of OCPP 1.6 of a transaction kept as a ticket's, or
        /// as one that may be.
        /// </summary>
        private async Task TicketStopTransaction16(OCPPv1_6.CP.StopTransactionRequest Request)
        {

            var station  = Request.NetworkPath.Source.ToString();
            var key      = TicketUse.KeyOf(station, Request.TransactionId.ToString());

            TicketUse? ended    = null;
            TicketUse? keyless  = null;
            var        ticket   = false;

            lock (ticketLock)
            {

                if (!ticketUses.TryGetValue(key, out var use) || use.Ended is not null)
                    return;

                use.Ended          = Request.StopTimestamp;
                use.StoppedReason  = Request.Reason?.ToString();

                if (Request.MeterStop.Value >= (use.MeterStartWh ?? 0))
                    use.MeterStopWh = Request.MeterStop.Value;

                use.AddSample(new ChargeSample(Request.StopTimestamp, use.EnergyWh, null));

                KeepSigned(use, Request.TransactionData);

                SaveTicketUses();

                ticket = IsATicket(use);

                // Signed without its key: its record made once it was asked
                // for - see CSMS.MeterKeys.cs.
                if (NeedsTheMetersKey(use))
                {
                    usesAwaitingTheKey.Add(use.Key);
                    keyless = use;
                }

                else if (ticket)
                    ended = use;

            }

            // Not awaited: the station's answer comes over the connection
            // whose message is being handled here.
            if (keyless is not null)
                _ = Task.Run(() => EndWithTheMetersKey(keyless, ticket, OCPP16: true));

            if (ended is not null)
                await EndOfATicketUse(ended);

        }

        #endregion


        #region (private) NewUseOf(Use)

        /// <summary>
        /// A use that was just kept: where it makes its ticket one started on
        /// twice - or confirms uses of OCPP 1.6 as a ticket's -, what there is
        /// to say. Under the lock.
        /// </summary>
        private TicketUsedTwice? NewUseOf(TicketUse Use)
        {

            var twice = UsedTwiceOf(Use.ShortId);

            if (twice is null)
                return null;

            // Every use names the others, as the page shows them.
            foreach (var use in twice.Uses)
            {

                use.UsedAlsoIn.Clear();
                use.UsedAlsoIn.AddRange(twice.Uses.Where(other => other != use).Select(other => other.Key));

                use.EMSP ??= twice.EMSP;

            }

            return twice;

        }

        #endregion

        #region (private) SayUsedTwice(Twice)

        /// <summary>
        /// A ticket started on twice: said in the log, told to the EMSP that
        /// issued it, handed to whoever listens - and the uses of OCPP 1.6 it
        /// confirms as a ticket's, which ended already, made charge detail
        /// records.
        /// </summary>
        private async Task SayUsedTwice(TicketUsedTwice Twice)
        {

            Log.Warning($"The charging ticket {TicketIds.Masked(Twice.TicketId)} of {Twice.EMSP ?? "an EMSP no station named"} was started on {Twice.Uses.Count} times: " +
                        String.Join(", ", Twice.Uses.Select(use => $"'{use.TransactionId}' of '{use.Station}' at {use.Started:o}")) + ". " +
                        "Its key was copied; the EMSP is owed for each, and is sent each.",
                        "tickets", "security");

            // The EMSP is told of each use it was not told of: all of them again.
            lock (ticketLock)
            {

                var now = TimeProvider.GetUtcNow();

                foreach (var use in Twice.Uses.Where(use => use.TwiceReported is null))
                {
                    use.NextTwiceReport      = now;
                    use.TwiceReportAttempts  = 0;
                    use.TwiceReportProblem   = null;
                }

                SaveTicketUses();

            }

            await ReportUsedTwice(TicketIds.ShortOf(Twice.TicketId));

            foreach (var use in Twice.Uses.Where(use => use.Ended is not null && use.CDRState is null).ToArray())
                await EndOfATicketUse(use);

            if (OnTicketUsedTwice is { } handlers)
                foreach (var handler in handlers.GetInvocationList().Cast<Func<TicketUsedTwice, Task>>())
                {
                    try
                    {
                        await handler(Twice);
                    }
                    catch (Exception e)
                    {
                        Log.Exception(e, "Telling of a charging ticket started on twice failed", "tickets");
                    }
                }

        }

        #endregion

        #region (private) ReportUsedTwice(ShortId)

        /// <summary>
        /// Tell the EMSP of a ticket started on twice - where a use of it was
        /// not told yet - and, where it did not take it, say when it is told
        /// again: not for a report it cannot read, or a ticket it did not
        /// issue, which no second attempt changes.
        /// </summary>
        /// <param name="ShortId">The first 20 characters of the ticket's id.</param>
        private async Task ReportUsedTwice(String ShortId)
        {

            var version = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault();

            TicketUsedTwice? twice;

            lock (ticketLock)
            {

                twice = UsedTwiceOf(ShortId);

                if (twice is null || twice.Uses.All(use => use.TwiceReported is not null))
                    return;

            }

            String?  refused;
            Boolean  again;

            if (version is null)
                (refused, again) = ("this CSMS offers no OCPI 2.3.0, whose partners are told", false);

            else if (!version.TicketUsedTwiceReport(twice, out var target, out var authorization, out var report, out refused))
                again = twice.EMSP is not null;

            else
                (refused, again) = await PostTicketReport(target, authorization, report);

            var now = TimeProvider.GetUtcNow();

            lock (ticketLock)
            {

                foreach (var use in twice.Uses)
                {

                    if (refused is null)
                    {
                        use.TwiceReported       = now;
                        use.TwiceReportProblem  = null;
                        use.NextTwiceReport     = null;
                    }

                    else if (use.TwiceReported is null)
                    {
                        use.TwiceReportAttempts++;
                        use.TwiceReportProblem  = refused;
                        use.NextTwiceReport     = again
                                                      ? now + TicketCDRRetryDelays[Math.Min(use.TwiceReportAttempts, TicketCDRRetryDelays.Count) - 1]
                                                      : null;
                    }

                }

                SaveTicketUses();

            }

            var masked = TicketIds.Masked(twice.TicketId);

            if (refused is null)
                Log.Notice ($"{twice.EMSP} took the report of its charging ticket {masked} as started on {twice.Uses.Count} times.", "tickets", "security");
            else if (again)
                Log.Warning($"{twice.EMSP ?? "The EMSP"} did not take the report of its charging ticket {masked} as started on {twice.Uses.Count} times, and is told again from {twice.Uses.Max(use => use.NextTwiceReport):o}: {refused}", "tickets", "security");
            else
                Log.Warning($"{twice.EMSP ?? "The EMSP"} is not told of its charging ticket {masked} as started on {twice.Uses.Count} times: {refused}", "tickets", "security");

        }

        #endregion

        #region (private) PostTicketReport(Target, Authorization, Report)

        /// <summary>
        /// POST a report to an EMSP: why it was not taken, or null where it was
        /// - and whether it is worth sending again.
        /// </summary>
        private async Task<(String? Refused, Boolean Again)> PostTicketReport(Uri      Target,
                                                                            String   Authorization,
                                                                            JObject  Report)
        {

            try
            {

                using var http     = new HttpClient(NameResolution.HTTPHandler(DNSClient), disposeHandler: true) { Timeout = TicketReportTimeout };

                using var request  = new HttpRequestMessage(HttpMethod.Post, Target) {
                                         Content = new StringContent(Report.ToString(Formatting.None), Encoding.UTF8, "application/json")
                                     };

                request.Headers.TryAddWithoutValidation("Authorization", Authorization);

                using var response = await http.SendAsync(request);

                if (response.IsSuccessStatusCode)
                    return (null, false);

                var status  = (Int32) response.StatusCode;
                var body    = (await response.Content.ReadAsStringAsync()).Trim();

                if (body.Length > 200)
                    body = body[..200] + "...";

                return ($"{status} {response.ReasonPhrase}{(body.Length > 0 ? $": {body}" : "")} from {Target}",
                        status is not (400 or 404));

            }
            catch (Exception e)
            {
                return ($"{e.Message} ({Target})", true);
            }

        }

        #endregion

        #region (private) EndOfATicketUse(Use)

        /// <summary>
        /// A transaction of a ticket ended: made the charge detail record of
        /// OCPI 2.3.0 the EMSP is sent, and sent.
        /// </summary>
        private async Task EndOfATicketUse(TicketUse Use)
        {

            var version = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault();

            lock (ticketLock)
            {

                if (Use.CDRState is not null)
                    return;

                Use.EMSP ??= EMSPOf(Use.ShortId);

                var fullId = Use.HasFullId ? Use.IdToken : FullIdOf(Use.ShortId);

                String? why;

                if (version is null)
                    why = "this CSMS offers no OCPI 2.3.0, the version whose locations know their charging stations";

                else if (fullId is null)
                    why = "the full id of its ticket is not known";

                else if (version.TicketCDR(Use, fullId, out var cdr, out why) && cdr is not null)
                {

                    Use.CDR             = cdr;
                    Use.CDRState        = TicketCDRStates.Pending;
                    Use.CDRProblem      = null;
                    Use.NextCDRAttempt  = TimeProvider.GetUtcNow();

                    SaveTicketUses();

                    why = null;

                }

                if (why is not null)
                {

                    Use.CDRState    = TicketCDRStates.None;
                    Use.CDRProblem  = why;

                    SaveTicketUses();

                    Log.Warning($"The transaction '{Use.TransactionId}' of '{Use.Station}', of the charging ticket {TicketIds.Masked(Use.IdToken)}, ended, and is no charge detail record: {why}.", "tickets", "cdrs");

                    return;

                }

            }

            Log.Info($"The transaction '{Use.TransactionId}' of '{Use.Station}', of the charging ticket {TicketIds.Masked(Use.IdToken)}, ended: {Use.EnergyWh / 1000m:0.###} kWh, the charge detail record '{Use.CDR?.Value<String>("id")}' for {Use.EMSP}.", "tickets", "cdrs");

            await SendTicketCDR(Use);

        }

        #endregion

        #region (private) SendTicketCDR(Use)

        /// <summary>
        /// Send the charge detail record of a use to its EMSP - and, where it
        /// was not taken, say when it is sent again.
        /// </summary>
        private async Task SendTicketCDR(TicketUse Use)
        {

            var version = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault();

            JObject?  cdr;
            String?   emsp;

            lock (ticketLock)
            {

                if (Use.CDRState != TicketCDRStates.Pending)
                    return;

                cdr   = Use.CDR;
                emsp  = Use.EMSP;

            }

            var refused = version is null
                              ? "this CSMS offers OCPI 2.3.0 no longer"
                              : cdr is null || emsp is null
                                    ? "there is no charge detail record, or no EMSP to send it to"
                                    : await version.SendCDR(cdr, emsp);

            var now = TimeProvider.GetUtcNow();

            lock (ticketLock)
            {

                if (refused is null)
                {
                    Use.CDRState        = TicketCDRStates.Sent;
                    Use.CDRSent         = now;
                    Use.CDRProblem      = null;
                    Use.NextCDRAttempt  = null;
                }
                else
                {
                    Use.CDRAttempts++;
                    Use.CDRProblem      = refused;
                    Use.NextCDRAttempt  = now + TicketCDRRetryDelays[Math.Min(Use.CDRAttempts, TicketCDRRetryDelays.Count) - 1];
                }

                SaveTicketUses();

            }

            if (refused is null)
                Log.Notice ($"The charge detail record '{cdr?.Value<String>("id")}' of the charging ticket {TicketIds.Masked(Use.IdToken)} was taken by {emsp} (OCPI 2.3.0).", "tickets", "cdrs", "ocpi");
            else
                Log.Warning($"The charge detail record '{cdr?.Value<String>("id")}' of the charging ticket {TicketIds.Masked(Use.IdToken)} was not taken by {emsp ?? "its EMSP"} (OCPI 2.3.0), and is sent again from {Use.NextCDRAttempt:o}: {refused}", "tickets", "cdrs", "ocpi");

        }

        #endregion

        #region (private) SweepTicketUses()

        /// <summary>
        /// Send again what the EMSPs did not take - charge detail records and
        /// reports of tickets started on twice -, once it is time to; give up
        /// on what is kept no longer, and let go of uses kept long enough.
        /// </summary>
        private async Task SweepTicketUses()
        {

            // One sweep at a time: a timer does not wait for the last.
            if (Interlocked.Exchange(ref ticketSweeping, 1) == 1)
                return;

            try
            {

                var now         = TimeProvider.GetUtcNow();
                var due         = new List<TicketUse>();
                var reports     = new List<String>();
                var unrecorded  = new List<TicketUse>();
                var keyless     = new List<TicketUse>();

                lock (ticketLock)
                {

                    var gone = ticketUses.Values.
                                   Where(use => use.Ended is DateTimeOffset ended
                                                    ? ended + KeepTicketUsesFor     < now
                                                    : use.Seen + KeepOpenTicketUsesFor < now).
                                   ToArray();

                    foreach (var use in gone)
                    {

                        if (use.CDRState == TicketCDRStates.Pending)
                            Log.Warning($"The charge detail record '{use.CDR?.Value<String>("id")}' of the charging ticket {TicketIds.Masked(use.IdToken)} was never taken by {use.EMSP}, and is given up on: {use.CDRProblem}", "tickets", "cdrs");

                        if (use.TwiceReported is null && use.NextTwiceReport is not null)
                            Log.Warning($"{use.EMSP ?? "The EMSP"} never took the report of its charging ticket {TicketIds.Masked(use.IdToken)} as started on twice, and it is given up on: {use.TwiceReportProblem}", "tickets", "security");

                        ticketUses.Remove(use.Key);

                    }

                    due.AddRange(ticketUses.Values.Where(use => use.CDRState == TicketCDRStates.Pending &&
                                                                (use.NextCDRAttempt ?? now) <= now));

                    // Ended, and no record made: this CSMS stopped while the
                    // end waited for the key of its meter, or before it made
                    // the record - see CSMS.MeterKeys.cs.
                    foreach (var use in ticketUses.Values.Where(use => use.Ended    is not null &&
                                                                       use.CDRState is null     &&
                                                                       !usesAwaitingTheKey.Contains(use.Key) &&
                                                                       IsATicket(use)))
                    {

                        if (!NeedsTheMetersKey(use))
                            unrecorded.Add(use);

                        else if (AskAgainNow(use.Key, use.Station, now))
                        {
                            usesAwaitingTheKey.Add(use.Key);
                            keyless.Add(use);
                        }

                    }

                    reports.AddRange(ticketUses.Values.Where (use => use.TwiceReported is null &&
                                                                     use.NextTwiceReport is DateTimeOffset next && next <= now).
                                                       Select(use => use.ShortId).
                                                       Distinct());

                    if (gone.Length > 0)
                        SaveTicketUses();

                }

                foreach (var use in due)
                    await SendTicketCDR(use);

                foreach (var use in keyless)
                {
                    Log.Info($"The transaction '{use.TransactionId}' of '{use.Station}', of the charging ticket {TicketIds.Masked(use.IdToken)}, ended at {use.Ended:o} and waited for the key of its meter when this CSMS stopped: it is asked for again, and its record made.", "tickets", "transparency");
                    _ = Task.Run(() => EndWithTheMetersKey(use, IsATicket: true, OCPP16: use.Protocol == "ocpp1.6"));
                }

                foreach (var use in unrecorded)
                    await EndOfATicketUse(use);

                foreach (var shortId in reports)
                    await ReportUsedTwice(shortId);

            }
            catch (Exception e)
            {
                Log.Exception(e, "Sending the charge detail records of the charging tickets again failed", "tickets", "cdrs");
            }
            finally
            {
                Interlocked.Exchange(ref ticketSweeping, 0);
            }

        }

        /// <summary>
        /// A sweep now, for the tests: what is due is sent.
        /// </summary>
        internal Task SweepTicketUsesNow()
            => SweepTicketUses();

        #endregion

        #region (private) SaveTicketUses()

        /// <summary>
        /// Write the uses down; under the lock.
        /// </summary>
        private void SaveTicketUses()
            => ticketStore?.Save(ticketUses.Values);

        #endregion

    }

}
