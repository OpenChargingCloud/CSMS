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

using Newtonsoft.Json.Linq;

using cloud.charging.open.CSMS.ChargingTickets;
using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.RoamingCharges;
using cloud.charging.open.CSMS.WebPayments;

using OCPPv1_6 = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv2_1 = cloud.charging.open.protocols.OCPPv2_1;
using V        = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The transactions started with a card of a roaming partner: each is a
    /// session of OCPI 2.3.0 its partner is told of while it runs, and the
    /// charge detail record its partner is sent once it ended.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A transaction is kept here from the moment its card was accepted (see
    /// CSMS.Authorization.cs): in OCPP 2.1 from the TransactionEvent that names
    /// the card - which need not be the first, as a station may start with the
    /// cable -, in OCPP 1.6 from the StartTransaction. A card that was turned
    /// away is nobody's to bill, and a charge paid for on the payment page or
    /// started with a charging ticket is not made one of a card by the card
    /// that ends it.
    /// </para>
    /// <para>
    /// The session is told at the start, then at most once within
    /// <see cref="CardSessionUpdatePeriod"/>, however often the station says
    /// what its meter reads, and at the end. Its partner is told by the change
    /// of the session itself (see OCPIv2_3_0.Telling.cs).
    /// </para>
    /// <para>
    /// Only OCPI 2.3.0 knows here which charging station stands at which
    /// location: a card of a partner this operator meets on an older version
    /// alone is no session and no charge detail record, which the log says.
    /// </para>
    /// <para>
    /// Nothing of it is waited for where the station's message is handled: a
    /// partner that is slow to answer does not hold up a station.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// The directory, beside the configuration file, the charges of cards
        /// are kept in.
        /// </summary>
        public const String  RoamingChargesDirectoryName  = "roaming-charges";

        /// <summary>
        /// The file of the charges of cards, in that directory.
        /// </summary>
        public const String  CardChargesFileName          = "card-charges.json";

        /// <summary>
        /// How often the session of a charge under way is told at most.
        /// </summary>
        public static readonly TimeSpan  CardSessionUpdatePeriod   = TimeSpan.FromMinutes(1);

        /// <summary>
        /// How often the charges are looked at: sessions to tell, charge detail
        /// records to send again.
        /// </summary>
        public static readonly TimeSpan  CardSweepPeriod           = TimeSpan.FromMinutes(1);

        /// <summary>
        /// How long a charge is kept after it ended, where nothing of it is
        /// left to send.
        /// </summary>
        public static readonly TimeSpan  KeepCardChargesFor        = TimeSpan.FromDays(30);

        /// <summary>
        /// How long the charge detail record of a charge is sent again where
        /// its partner does not take it.
        /// </summary>
        public static readonly TimeSpan  KeepUntakenCardCDRsFor    = TimeSpan.FromDays(90);

        /// <summary>
        /// How long the end of a charge is waited for after the station last
        /// said something of it.
        /// </summary>
        public static readonly TimeSpan  KeepOpenCardChargesFor    = TimeSpan.FromDays(30);

        /// <summary>
        /// How long an accepted card is remembered until the message that named
        /// it was answered.
        /// </summary>
        private static readonly TimeSpan  CardStartsKeptFor        = TimeSpan.FromMinutes(10);

        /// <summary>
        /// How long what a station said of a transaction before a card was
        /// shown is remembered.
        /// </summary>
        private static readonly TimeSpan  CardlessKeptFor          = TimeSpan.FromDays(1);

        /// <summary>
        /// What a station of OCPP 2.1 said of a transaction no card was shown
        /// for yet: it names its EVSE once, with the cable plugged in.
        /// </summary>
        private sealed class CardlessTransaction
        {
            public DateTimeOffset  Heard          { get; set; }
            public UInt16?         EVSEId         { get; set; }
            public Byte?           ConnectorId    { get; set; }
            public Decimal?        MeterWh        { get; set; }
        }

        private readonly Dictionary<String, CardCharge>                                       cardCharges     = [];
        private readonly Dictionary<String, CardlessTransaction>                              cardless        = [];
        private readonly HashSet<String>                                                      cardEnds        = [];
        private readonly ConcurrentDictionary<String, (DateTimeOffset At, AcceptedCard Card)>  cardStarts      = new();
        private readonly ConcurrentDictionary<Task, Byte>                                     cardWork        = new();
        private readonly Object                                                               cardLock        = new();
        private readonly SemaphoreSlim                                                        cardSessions    = new(1, 1);
        private          CardChargeStore?                                                     cardStore;
        private          ITimer?                                                              cardSweep;
        private          Int32                                                                cardSweeping;
        private          Boolean                                                              cardsUnsaved;

        #endregion


        #region (private) BuildCardCharges()

        /// <summary>
        /// Read the charges kept, and follow the transactions of the stations,
        /// once they were answered - as the charging tickets are.
        /// </summary>
        private void BuildCardCharges()
        {

            cardStore = new CardChargeStore(Path.Combine(Path.GetDirectoryName(ConfigFile.Path) ?? ".", RoamingChargesDirectoryName, CardChargesFileName));
            cardStore.OnProblem += problem => Log.Warning(problem, "cards", "store");

            foreach (var kept in cardStore.Load())
                cardCharges[kept.Key] = kept;

            csms01.OCPP.OUT.OnTransactionEventResponseSent  += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {
                CardTransactionEvent(request);
                return Task.CompletedTask;
            };

            csms16.OCPP.OUT.OnStartTransactionResponseSent  += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {
                CardStartTransaction16(request, response);
                return Task.CompletedTask;
            };

            csms16.OCPP.OUT.OnMeterValuesResponseSent       += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {
                CardMeterValues16(request);
                return Task.CompletedTask;
            };

            csms16.OCPP.OUT.OnStopTransactionResponseSent   += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {
                CardStopTransaction16(request);
                return Task.CompletedTask;
            };

        }

        #endregion

        #region (private) StartCardCharges() / StopCardCharges()

        /// <summary>
        /// Tell the sessions, and send again what the partners did not take,
        /// from now on.
        /// </summary>
        private void StartCardCharges()
        {
            cardSweep ??= TimeProvider.CreateTimer(_ => _ = SweepCardCharges(), null, CardSweepPeriod, CardSweepPeriod);
        }

        /// <summary>
        /// Stop, and write the charges down - after what is under way, which is
        /// not waited for longer than a moment: what it leaves undone is taken
        /// up again after the next start.
        /// </summary>
        private async Task StopCardCharges()
        {

            if (cardSweep is not null)
            {
                await cardSweep.DisposeAsync();
                cardSweep = null;
            }

            await Task.WhenAny(
                      Task.WhenAll(cardWork.Keys),
                      Task.Delay(TimeSpan.FromSeconds(5))
                  );

            lock (cardLock)
                SaveCardCharges();

        }

        #endregion

        #region (private) InTheCardBackground(Work, What)

        /// <summary>
        /// Do something a station does not wait for.
        /// </summary>
        private void InTheCardBackground(Func<Task>  Work,
                                         String      What)
        {

            var task = Task.Run(async () => {
                           try
                           {
                               await Work();
                           }
                           catch (Exception e)
                           {
                               Log.Exception(e, What, "cards", "ocpi");
                           }
                       });

            cardWork[task] = 0;

            _ = task.ContinueWith(done => cardWork.TryRemove(done, out _), TaskScheduler.Default);

        }

        #endregion


        #region CardCharges / CardChargeOf(Station, TransactionId) / CardChargesJSON()

        /// <summary>
        /// Every transaction started with a card of a roaming partner this CSMS
        /// knows of, in the order it heard of them.
        /// </summary>
        public IReadOnlyList<CardCharge> CardCharges
        {
            get
            {
                lock (cardLock)
                    return [.. cardCharges.Values.OrderBy(charge => charge.Seen)];
            }
        }

        /// <summary>
        /// The charge of a card that is the given transaction of a station, or
        /// null.
        /// </summary>
        public CardCharge? CardChargeOf(String  Station,
                                        String  TransactionId)
        {
            lock (cardLock)
                return cardCharges.GetValueOrDefault(RoamingCharge.KeyOf(Station, TransactionId));
        }

        /// <summary>
        /// The charges as a page reads them: without what their meters said,
        /// which is in each charge's own.
        /// </summary>
        public JObject CardChargesJSON()
        {
            lock (cardLock)
                return new JObject(
                           new JProperty("charges", new JArray(cardCharges.Values.
                                                                   OrderBy(charge => charge.Seen).
                                                                   Select (charge => charge.ToJSON(WithDetails: false))))
                       );
        }

        /// <summary>
        /// A charge as a page reads it, with what its meter said; null where it
        /// is not known.
        /// </summary>
        public JObject? CardChargeJSON(String  Station,
                                       String  TransactionId)
        {
            lock (cardLock)
                return cardCharges.GetValueOrDefault(RoamingCharge.KeyOf(Station, TransactionId))?.ToJSON();
        }

        #endregion


        #region (private) StartedWithACard(Station, TransactionId, Card)

        /// <summary>
        /// The card of a transaction was accepted: remembered until the message
        /// that named it is answered.
        /// </summary>
        private void StartedWithACard(String        Station,
                                      String        TransactionId,
                                      AcceptedCard  Card)
        {

            var now = TimeProvider.GetUtcNow();

            // Those whose answer was never sent - the station went - are let go.
            foreach (var (key, start) in cardStarts)
                if (now - start.At > CardStartsKeptFor)
                    cardStarts.TryRemove(key, out _);

            cardStarts[RoamingCharge.KeyOf(Station, TransactionId)] = (now, Card);

        }

        #endregion

        #region (private) PaidForOtherwise(Station, TransactionId)

        /// <summary>
        /// Whether a transaction is paid for by something else than a card:
        /// on the payment page, or with a charging ticket.
        /// </summary>
        private Boolean PaidForOtherwise(String  Station,
                                         String  TransactionId)
        {

            lock (payLock)
                if (paySessions.Values.Any(session => session.Station       == Station &&
                                                      session.TransactionId == TransactionId))
                    return true;

            lock (ticketLock)
                return ticketUses.ContainsKey(RoamingCharge.KeyOf(Station, TransactionId));

        }

        #endregion

        #region (private static) Follow(Charge, Request)

        /// <summary>
        /// What a TransactionEvent of OCPP 2.1 says of a transaction a roaming
        /// partner pays for: where it is, what its meter read and signed, and
        /// whether the car takes energy. Under the lock of the charge.
        /// </summary>
        private static void Follow(RoamingCharge                        Charge,
                                   OCPPv2_1.CS.TransactionEventRequest  Request)
        {

            // From the first event on: a station names its EVSE once.
            var (evseId, connectorId) = EVSEOf(Request);

            Charge.EVSEId       ??= evseId;
            Charge.ConnectorId  ??= connectorId;

            if (Request.EventType == OCPPv2_1.TransactionEvents.Started)
                Charge.Started = Request.Timestamp;

            foreach (var (at, reading) in EnergyReadingsOf(Request))
                Charge.AddReading(at, reading);

            if (ChargingOf(Request) is Boolean charging)
                Charge.AddSample(new ChargeSample(Request.Timestamp, Charge.EnergyWh, charging));

            // What its meter signed, and where it read at a change of the
            // tariff: the cuts of the charging periods of its record.
            KeepSigned     (Charge,               Request.MeterValues);
            TariffChangedAt(Charge.TariffChanges, Request);

        }

        #endregion

        #region (private static) EVSEOf(Request)

        /// <summary>
        /// The EVSE and the connector a TransactionEvent names, from 1.
        /// </summary>
        private static (UInt16? EVSEId, Byte? ConnectorId) EVSEOf(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            if (Request.EVSE is not { } evse)
                return (null, null);

            return (UInt16.TryParse(evse.Id.ToString(), out var evseId) && evseId > 0
                        ? evseId
                        : null,
                    evse.ConnectorId is { } connector && Byte.TryParse(connector.ToString(), out var connectorId) && connectorId > 0
                        ? connectorId
                        : null);

        }

        #endregion


        #region (private) CardTransactionEvent(Request)

        /// <summary>
        /// A TransactionEvent of OCPP 2.1: where its card was accepted, a charge
        /// from then on - and where it is of a charge, what it says of it.
        /// </summary>
        private void CardTransactionEvent(OCPPv2_1.CS.TransactionEventRequest Request)
        {

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Request.TransactionInfo.Id.ToString();
            var key            = RoamingCharge.KeyOf(station, transactionId);
            var ending         = Request.EventType == OCPPv2_1.TransactionEvents.Ended;
            var accepted       = cardStarts.TryRemove(key, out var start);

            // Before the lock of the cards: it takes others.
            if (accepted && CardChargeOf(station, transactionId) is null && PaidForOtherwise(station, transactionId))
                accepted = false;

            CardCharge? charge;

            lock (cardLock)
            {

                if (!cardCharges.TryGetValue(key, out charge))
                {

                    cardless.TryGetValue(key, out var before);

                    if (!accepted)
                    {

                        if (ending)
                            cardless.Remove(key);

                        else
                        {

                            before ??= cardless[key] = new CardlessTransaction();

                            var (evseId, connectorId) = EVSEOf(Request);

                            before.Heard          = TimeProvider.GetUtcNow();
                            before.EVSEId       ??= evseId;
                            before.ConnectorId  ??= connectorId;

                            foreach (var (_, reading) in EnergyReadingsOf(Request))
                                before.MeterWh = reading;

                        }

                        return;

                    }

                    cardless.Remove(key);

                    charge = new CardCharge(
                                 station,
                                 transactionId,
                                 "ocpp2.1",
                                 start.Card,
                                 TimeProvider.GetUtcNow(),
                                 Request.Timestamp
                             ) {
                                 EVSEId       = before?.EVSEId,
                                 ConnectorId  = before?.ConnectorId,
                                 Offline      = Request.Offline ?? false
                             };

                    // What the meter read before the card was shown, where it
                    // does not say so now: the charge begins there.
                    if (before?.MeterWh is Decimal meter && !EnergyReadingsOf(Request).Any())
                        charge.AddReading(Request.Timestamp, meter);

                    KeepNewCardCharge(charge);

                }

                else if (charge.Ended is not null)
                    return;

                Follow(charge, Request);

                if (ending)
                {
                    charge.Ended          = Request.Timestamp;
                    charge.StoppedReason  = Request.TransactionInfo.StoppedReason?.ToString();
                }

                CardChargeChanged(charge);

            }

        }

        #endregion

        #region (private) CardStartTransaction16(Request, Response)

        /// <summary>
        /// A StartTransaction of OCPP 1.6 whose card was accepted.
        /// </summary>
        private void CardStartTransaction16(OCPPv1_6.CP.StartTransactionRequest   Request,
                                            OCPPv1_6.CS.StartTransactionResponse  Response)
        {

            var station        = Request.NetworkPath.Source.ToString();
            var transactionId  = Response.TransactionId.ToString();
            var key            = RoamingCharge.KeyOf(station, transactionId);

            if (!cardStarts.TryRemove(key, out var start))
                return;

            lock (cardLock)
            {

                if (cardCharges.ContainsKey(key))
                    return;

                var charge = new CardCharge(
                                 station,
                                 transactionId,
                                 "ocpp1.6",
                                 start.Card,
                                 TimeProvider.GetUtcNow(),
                                 Request.StartTimestamp
                             );

                if (Request.ConnectorId.Value is > 0 and <= UInt16.MaxValue)
                {
                    charge.EVSEId       = (UInt16) Request.ConnectorId.Value;
                    charge.ConnectorId  = 1;
                }

                charge.AddReading(Request.StartTimestamp, Request.MeterStart.Value);

                KeepNewCardCharge(charge);
                CardChargeChanged(charge);

            }

        }

        #endregion

        #region (private) CardMeterValues16(Request)

        /// <summary>
        /// MeterValues of OCPP 1.6 that name the transaction of a charge. Those
        /// that name none are nobody's: the connector alone does not say whose
        /// energy it was.
        /// </summary>
        private void CardMeterValues16(OCPPv1_6.CP.MeterValuesRequest Request)
        {

            if (Request.TransactionId is not { } transactionId)
                return;

            lock (cardLock)
            {

                if (!cardCharges.TryGetValue(RoamingCharge.KeyOf(Request.NetworkPath.Source.ToString(), transactionId.ToString()), out var charge) ||
                    charge.Ended is not null)
                {
                    return;
                }

                foreach (var (at, reading) in EnergyReadingsOf(Request.MeterValues))
                    charge.AddReading(at, reading);

                KeepSigned(charge, Request.MeterValues);

                CardChargeChanged(charge);

            }

        }

        #endregion

        #region (private) CardStopTransaction16(Request)

        /// <summary>
        /// A StopTransaction of OCPP 1.6 of a charge. What its transaction data
        /// read is taken only where no MeterValues came while it ran, as they
        /// say the same.
        /// </summary>
        private void CardStopTransaction16(OCPPv1_6.CP.StopTransactionRequest Request)
        {

            lock (cardLock)
            {

                if (!cardCharges.TryGetValue(RoamingCharge.KeyOf(Request.NetworkPath.Source.ToString(), Request.TransactionId.ToString()), out var charge) ||
                    charge.Ended is not null)
                {
                    return;
                }

                if (charge.Samples.Count <= 1)
                    foreach (var (at, reading) in EnergyReadingsOf(Request.TransactionData))
                        charge.AddReading(at, reading);

                charge.Ended          = Request.StopTimestamp;
                charge.StoppedReason  = Request.Reason?.ToString();

                // What the station says it ended at is what counts.
                if (Request.MeterStop.Value >= (charge.MeterStartWh ?? 0))
                    charge.MeterStopWh = Request.MeterStop.Value;

                charge.AddSample(new ChargeSample(Request.StopTimestamp, charge.EnergyWh, null));

                KeepSigned(charge, Request.TransactionData);

                CardChargeChanged(charge);

            }

        }

        #endregion


        #region (private) KeepNewCardCharge(Charge)

        /// <summary>
        /// Keep a charge that began; under the lock.
        /// </summary>
        private void KeepNewCardCharge(CardCharge Charge)
        {

            cardCharges[Charge.Key] = Charge;

            SaveCardCharges();

            Log.Info($"The transaction '{Charge.TransactionId}' of '{Charge.Station}' was started with the card {Masked(Charge.Card.UID)} of {Charge.EMSP}" +
                     $"{(Charge.Card.Asked ? ", which allowed it in real time" : "")}{(Charge.Offline ? ", offline" : "")}.",
                     "cards", "station");

        }

        #endregion

        #region (private) CardChargeChanged(Charge)

        /// <summary>
        /// The station said something of a charge: its session is told, where
        /// it is time to - and where it ended, its charge detail record made
        /// and sent. Under the lock.
        /// </summary>
        private void CardChargeChanged(CardCharge Charge)
        {

            Charge.SessionOutdated = true;

            if (Charge.Ended is not null)
            {
                SaveCardCharges();
                EndTheCardCharge(Charge);
                return;
            }

            // What the meter reads is written down with the next sweep: the
            // next reading says it again.
            cardsUnsaved = true;

            var now = TimeProvider.GetUtcNow();

            if (Charge.NextSession is null || Charge.NextSession <= now)
            {
                Charge.NextSession = now + CardSessionUpdatePeriod;
                InTheCardBackground(() => TellTheSession(Charge), $"The session of the transaction '{Charge.TransactionId}' of '{Charge.Station}' could not be told");
            }

        }

        /// <summary>
        /// Close the session of a charge that ended and make its charge detail
        /// record, once; under the lock.
        /// </summary>
        private void EndTheCardCharge(CardCharge Charge)
        {
            if (Charge.CDRState is null && cardEnds.Add(Charge.Key))
                InTheCardBackground(() => EndOfACardCharge(Charge), $"The end of the transaction '{Charge.TransactionId}' of '{Charge.Station}' could not be settled");
        }

        #endregion

        #region (private) OCPIFor(Charge, out Why)

        /// <summary>
        /// The OCPI 2.3.0 the partner of a card is told over - or why it is
        /// not: only this version knows here where a charging station stands.
        /// </summary>
        private OCPIv2_3_0? OCPIFor(CardCharge   Charge,
                                    out String?  Why)
        {

            var version = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault();

            Why = version is null
                      ? "this CSMS offers no OCPI 2.3.0, the version whose locations know their charging stations"
                      : Charge.Card.Version != version.Label && !version.IsAPartner(Charge.Card.EMSP)
                            ? $"{Charge.EMSP} is a partner of OCPI {Charge.Card.Version} alone, and only OCPI {version.Label} knows where a charging station stands"
                            : null;

            return Why is null
                       ? version
                       : null;

        }

        #endregion

        #region (private) TellTheSession(Charge, GivenUp = false)

        /// <summary>
        /// Keep a charge as the session of OCPI it is now, which tells its
        /// partner - one at a time, so that none is overtaken by one before.
        /// </summary>
        private async Task TellTheSession(CardCharge  Charge,
                                          Boolean     GivenUp   = false)
        {

            await cardSessions.WaitAsync();

            try
            {

                V.Session?      session   = null;
                String?         why;
                DateTimeOffset  updated;
                OCPIv2_3_0?     version;

                lock (cardLock)
                {

                    // Said already by one that came first.
                    if (!Charge.SessionOutdated && !GivenUp)
                        return;

                    updated  = TimeProvider.GetUtcNow();

                    if (Charge.SessionUpdated is DateTimeOffset last && updated < last.AddMilliseconds(1))
                        updated = last.AddMilliseconds(1);

                    version  = OCPIFor(Charge, out why);

                    if (version is not null)
                        version.TryGetSession(Charge, updated, GivenUp, out session, out why);

                    Charge.SessionOutdated = false;

                }

                if (session is not null)
                    why = await version!.KeepSession(session);

                lock (cardLock)
                {

                    if (why is null)
                        Charge.SessionUpdated = updated;

                    // Said once, and not with every reading.
                    else if (Charge.SessionProblem != why)
                        Log.Warning($"The transaction '{Charge.TransactionId}' of '{Charge.Station}', of the card {Masked(Charge.Card.UID)} of {Charge.EMSP}, is no session: {why}.", "cards", "ocpi");

                    Charge.SessionProblem = why;

                    if (Charge.Ended is null)
                        cardsUnsaved = true;
                    else
                        SaveCardCharges();

                }

            }
            finally
            {
                cardSessions.Release();
            }

        }

        #endregion

        #region (private) EndOfACardCharge(Charge)

        /// <summary>
        /// A charge ended: its session is closed, and its charge detail record
        /// made and sent.
        /// </summary>
        private async Task EndOfACardCharge(CardCharge Charge)
        {

            try
            {

                await TellTheSession(Charge);

                lock (cardLock)
                {

                    if (Charge.CDRState is not null)
                        return;

                    var version = OCPIFor(Charge, out var why);

                    if (version is not null && version.CardCDR(Charge, out var cdr, out why))
                    {
                        Charge.CDR             = cdr;
                        Charge.CDRState        = TicketCDRStates.Pending;
                        Charge.CDRProblem      = null;
                        Charge.NextCDRAttempt  = TimeProvider.GetUtcNow();
                    }

                    else
                    {
                        Charge.CDRState        = TicketCDRStates.None;
                        Charge.CDRProblem      = why;
                    }

                    SaveCardCharges();

                    if (Charge.CDRState == TicketCDRStates.None)
                    {
                        Log.Warning($"The transaction '{Charge.TransactionId}' of '{Charge.Station}', of the card {Masked(Charge.Card.UID)} of {Charge.EMSP}, ended after {Charge.EnergyWh / 1000m:0.###} kWh, and is no charge detail record: {why}.", "cards", "cdrs");
                        return;
                    }

                    Log.Info($"The transaction '{Charge.TransactionId}' of '{Charge.Station}', of the card {Masked(Charge.Card.UID)} of {Charge.EMSP}, ended: {Charge.EnergyWh / 1000m:0.###} kWh, the charge detail record '{Charge.CDR?.Value<String>("id")}'.", "cards", "cdrs");

                }

                await SendCardCDR(Charge);

            }
            finally
            {
                lock (cardLock)
                    cardEnds.Remove(Charge.Key);
            }

        }

        #endregion

        #region (private) SendCardCDR(Charge)

        /// <summary>
        /// Send the charge detail record of a charge to its partner - and,
        /// where it was not taken, say when it is sent again. Only by whoever
        /// holds the charge in the ends under way.
        /// </summary>
        private async Task SendCardCDR(CardCharge Charge)
        {

            var version  = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault();

            var refused  = version is null
                               ? "this CSMS offers OCPI 2.3.0 no longer"
                               : Charge.CDR is null
                                     ? "there is no charge detail record"
                                     : await version.SendCDR(Charge.CDR, Charge.Card.EMSP);

            var now      = TimeProvider.GetUtcNow();

            lock (cardLock)
            {

                if (refused is null)
                {

                    Charge.CDRState        = TicketCDRStates.Sent;
                    Charge.CDRSent         = now;
                    Charge.CDRProblem      = null;
                    Charge.NextCDRAttempt  = null;

                    // Settled and taken: what it was settled by is in it.
                    Charge.Samples.Clear();

                }
                else
                {
                    Charge.CDRAttempts++;
                    Charge.CDRProblem      = refused;
                    Charge.NextCDRAttempt  = now + TicketCDRRetryDelays[Math.Min(Charge.CDRAttempts, TicketCDRRetryDelays.Count) - 1];
                }

                SaveCardCharges();

            }

            if (refused is null)
                Log.Notice ($"The charge detail record '{Charge.CDR?.Value<String>("id")}' of the card {Masked(Charge.Card.UID)} was taken by {Charge.EMSP} (OCPI 2.3.0).", "cards", "cdrs", "ocpi");
            else
                Log.Warning($"The charge detail record '{Charge.CDR?.Value<String>("id")}' of the card {Masked(Charge.Card.UID)} was not taken by {Charge.EMSP} (OCPI 2.3.0), and is sent again from {Charge.NextCDRAttempt:o}: {refused}", "cards", "cdrs", "ocpi");

        }

        #endregion

        #region (private) SweepCardCharges()

        /// <summary>
        /// Tell the sessions that changed since they were told, send again what
        /// the partners did not take, take up the ends this CSMS stopped
        /// before it settled them, and let go of what was kept long enough.
        /// </summary>
        private async Task SweepCardCharges()
        {

            // One sweep at a time: a timer does not wait for the last.
            if (Interlocked.Exchange(ref cardSweeping, 1) == 1)
                return;

            try
            {

                var now       = TimeProvider.GetUtcNow();
                var sessions  = new List<CardCharge>();
                var due       = new List<CardCharge>();
                var lost      = new List<CardCharge>();

                lock (cardLock)
                {

                    foreach (var old in cardless.Where(entry => now - entry.Value.Heard > CardlessKeptFor).ToArray())
                        cardless.Remove(old.Key);

                    foreach (var charge in cardCharges.Values.ToArray())
                    {

                        if (cardEnds.Contains(charge.Key))
                            continue;

                        if (charge.Ended is not DateTimeOffset ended)
                        {

                            var heard = charge.Samples.Select(sample => sample.At).Append(charge.Seen).Max();

                            if (heard + KeepOpenCardChargesFor < now)
                            {
                                cardCharges.Remove(charge.Key);
                                cardsUnsaved = true;
                                lost.Add(charge);
                            }

                            else if (charge.SessionOutdated && (charge.NextSession ?? now) <= now)
                            {
                                charge.NextSession = now + CardSessionUpdatePeriod;
                                sessions.Add(charge);
                            }

                        }

                        // Ended, and no record made: this CSMS stopped before.
                        else if (charge.CDRState is null)
                        {
                            charge.SessionOutdated = true;
                            EndTheCardCharge(charge);
                        }

                        else if (charge.CDRState == TicketCDRStates.Pending)
                        {

                            if (ended + KeepUntakenCardCDRsFor < now)
                            {
                                Log.Warning($"The charge detail record '{charge.CDR?.Value<String>("id")}' of the card {Masked(charge.Card.UID)} was never taken by {charge.EMSP}, and is given up on: {charge.CDRProblem}", "cards", "cdrs");
                                cardCharges.Remove(charge.Key);
                                cardsUnsaved = true;
                            }

                            else if ((charge.NextCDRAttempt ?? now) <= now && cardEnds.Add(charge.Key))
                                due.Add(charge);

                        }

                        else if (ended + KeepCardChargesFor < now)
                        {
                            cardCharges.Remove(charge.Key);
                            cardsUnsaved = true;
                        }

                    }

                    if (cardsUnsaved)
                        SaveCardCharges();

                }

                foreach (var charge in lost)
                {

                    Log.Warning($"The transaction '{charge.TransactionId}' of '{charge.Station}', of the card {Masked(charge.Card.UID)} of {charge.EMSP}, never ended, and nothing was heard of it for {KeepOpenCardChargesFor.TotalDays:0} days: it is no charge detail record, though {charge.EnergyWh / 1000m:0.###} kWh were charged.", "cards", "cdrs");

                    if (charge.SessionUpdated is not null)
                        await TellTheSession(charge, GivenUp: true);

                }

                foreach (var charge in sessions)
                    await TellTheSession(charge);

                foreach (var charge in due)
                {
                    try
                    {
                        await SendCardCDR(charge);
                    }
                    finally
                    {
                        lock (cardLock)
                            cardEnds.Remove(charge.Key);
                    }
                }

            }
            catch (Exception e)
            {
                Log.Exception(e, "Looking after the charges of the cards failed", "cards", "cdrs");
            }
            finally
            {
                Interlocked.Exchange(ref cardSweeping, 0);
            }

        }

        /// <summary>
        /// A sweep now, for the tests: what is due is told and sent.
        /// </summary>
        internal Task SweepCardChargesNow()
            => SweepCardCharges();

        #endregion

        #region (private) SaveCardCharges()

        /// <summary>
        /// Write the charges down; under the lock.
        /// </summary>
        private void SaveCardCharges()
        {
            cardsUnsaved = false;
            cardStore?.Save(cardCharges.Values);
        }

        #endregion

    }

}
