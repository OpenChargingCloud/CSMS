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

using System.Globalization;
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using cloud.charging.open.CSMS.WebPayments;

#endregion

namespace cloud.charging.open.CSMS.ChargingTickets
{

    /// <summary>
    /// What the id of a charging ticket looks like at a charging station -
    /// white paper "Charging Tickets" 0.4, sections 10.8 and 10.11.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A station of OCPP 2.1 starts the transaction with the ticket's id as
    /// its idToken: 32 hexadecimal characters, lower case, of the type
    /// ChargingTicket. A station of OCPP 1.6 has room for 20 characters in its
    /// idTag, and starts with the first 20 of them - 80 bits, which name the
    /// transaction and nothing else. So the first 20 characters are what two
    /// uses of one ticket have in common, whichever OCPP they came in.
    /// </para>
    /// <para>
    /// Or a station of OCPP 1.6 starts with an idTag that names the ticket in
    /// full: the EMSP that issued it and its id, "DE*GDF*" and the 32
    /// characters - longer than the CiString20 of OCPP 1.6, and so on purpose:
    /// with the first 20 characters alone, the first start of a ticket in
    /// OCPP 1.6 is no ticket's to this CSMS, and has no EMSP.
    /// </para>
    /// </remarks>
    public static class TicketIds
    {

        #region Data

        /// <summary>
        /// The length of a ticket's id: 16 bytes, as hexadecimal characters.
        /// </summary>
        public const Int32  FullLength   = 32;

        /// <summary>
        /// The length of the idTag of OCPP 1.6 a ticket is started with: a
        /// CiString20.
        /// </summary>
        public const Int32  ShortLength  = 20;

        private static readonly Regex  fullId   = new ("^[0-9a-f]{32}$", RegexOptions.CultureInvariant);
        private static readonly Regex  shortId  = new ("^[0-9a-f]{20}$", RegexOptions.CultureInvariant);
        private static readonly Regex  idTag16  = new (@"^([A-Za-z]{2}\*[A-Za-z0-9]{3})\*([0-9A-Fa-f]{32})$", RegexOptions.CultureInvariant);

        #endregion


        /// <summary>
        /// Whether the text is the full id of a ticket: 32 hexadecimal
        /// characters, lower case.
        /// </summary>
        public static Boolean IsFull(String? Text)
            => Text is not null && fullId.IsMatch(Text);

        /// <summary>
        /// Whether the text may be the idTag of OCPP 1.6 a ticket was started
        /// with: 20 hexadecimal characters, lower case. A card's UID of ten
        /// bytes may look the same, which is why such an idTag is a ticket only
        /// where the full id of a ticket begins with it.
        /// </summary>
        public static Boolean IsShort(String? Text)
            => Text is not null && shortId.IsMatch(Text);

        /// <summary>
        /// Whether the text is an idTag of OCPP 1.6 that names a ticket in
        /// full: the EMSP that issued it, and its id - "DE*GDF*" and 32
        /// hexadecimal characters, in either case.
        /// </summary>
        /// <param name="IdTag">The idTag.</param>
        /// <param name="EMSP">The EMSP, upper case: "DE*GDF"; empty where it is none.</param>
        /// <param name="TicketId">The full id of the ticket, lower case; empty where it is none.</param>
        public static Boolean TryParseIdTag16(String?     IdTag,
                                              out String  EMSP,
                                              out String  TicketId)
        {

            var match  = IdTag is not null ? idTag16.Match(IdTag) : null;
            var named  = match?.Success == true;

            EMSP       = named ? match!.Groups[1].Value.ToUpperInvariant() : "";
            TicketId   = named ? match!.Groups[2].Value.ToLowerInvariant() : "";

            return named;

        }

        /// <summary>
        /// The part of an id that every use of the ticket names: its first 20
        /// characters.
        /// </summary>
        public static String ShortOf(String Id)
            => Id.Length > ShortLength ? Id[..ShortLength] : Id;

        /// <summary>
        /// An id for the log and the pages: its first eight characters, which
        /// both kinds of use have, and which tell two tickets apart without
        /// naming one in full.
        /// </summary>
        public static String Masked(String Id)
            => Id.Length > 8 ? Id[..8] + "..." : Id;

    }


    /// <summary>
    /// One transaction a charging ticket was started with, at one charging
    /// station of this CSMS - white paper "Charging Tickets" 0.4, section 10.9.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Kept from the start of the transaction on, so that a second start of
    /// the same ticket - at another station, which did not know of the first,
    /// both being offline - is known when it comes, and not only once the EMSP
    /// holds two charge detail records of one ticket. When the transaction
    /// ends, it is the charge detail record the EMSP is sent.
    /// </para>
    /// <para>
    /// The ticket and the start request the holder signed come with the start
    /// of OCPP 2.1, in its customData: kept as they came, as the evidence that
    /// the EMSP promised to pay and that the holder asked for this start.
    /// </para>
    /// </remarks>
    public sealed class TicketUse
    {

        #region Data

        /// <summary>
        /// The most readings of the meter kept of one transaction: enough to
        /// settle it, and not a file without end for a station that sends a
        /// reading a second.
        /// </summary>
        public const Int32  MaxSamples  = 2000;

        #endregion

        #region Properties

        /// <summary>The charging station, by the name it connects under.</summary>
        public String              Station          { get; }

        /// <summary>The transaction, as the station - or, in OCPP 1.6, this CSMS - numbered it.</summary>
        public String              TransactionId    { get; }

        /// <summary>The OCPP the station spoke: "ocpp2.1" or "ocpp1.6".</summary>
        public String              Protocol         { get; }

        /// <summary>What the station started it with: the full id of the ticket - also where an idTag of OCPP 1.6 named it with its EMSP -, or in OCPP 1.6 its first 20 characters.</summary>
        public String              IdToken          { get; }

        /// <summary>When this CSMS first heard of it.</summary>
        public DateTimeOffset      Seen             { get; }

        /// <summary>When it started, as the station says.</summary>
        public DateTimeOffset      Started          { get; set; }

        /// <summary>The EMSP that issued the ticket, as the station named it: "DE*GDF".</summary>
        public String?             EMSP             { get; set; }

        /// <summary>The EVSE, as OCPP counts them: from 1.</summary>
        public UInt16?             EVSEId           { get; set; }

        /// <summary>The connector of that EVSE, from 1.</summary>
        public Byte?               ConnectorId      { get; set; }

        /// <summary>Whether the station started it while it was offline.</summary>
        public Boolean             Offline          { get; set; }

        /// <summary>The limits the station holds it to, as OCPP wrote them.</summary>
        public JObject?            Limits           { get; set; }

        /// <summary>The ticket and the start request, as they came in the customData of the start.</summary>
        public JObject?            Evidence         { get; set; }

        /// <summary>The meter, in Wh, when it started.</summary>
        public Decimal?            MeterStartWh     { get; set; }

        /// <summary>The meter, in Wh, when it ended - or the last reading while it runs.</summary>
        public Decimal?            MeterStopWh      { get; set; }

        /// <summary>When it ended, as the station says; null while it runs.</summary>
        public DateTimeOffset?     Ended            { get; set; }

        /// <summary>Why it ended, as the station says.</summary>
        public String?             StoppedReason    { get; set; }

        /// <summary>What the meter said, since the start, and whether the car took energy.</summary>
        public List<ChargeSample>  Samples          { get; } = [];

        /// <summary>The signed document of the meter (OCMF), the last one the station sent: the readings a tariff change is cut at.</summary>
        public String?             SignedMeterData  { get; set; }

        /// <summary>The public key of the meter, where the station sent it with its document.</summary>
        public String?             MeterPublicKey   { get; set; }

        /// <summary>The tariffs the CSMS gave it while it ran (ChangeTransactionTariff), asked or taken: each from when it held, a charging period of its own in the charge detail record.</summary>
        public List<WebPaymentTariffChange>  TariffChanges  { get; } = [];

        /// <summary>The charge detail record of OCPI it is, once it ended and one could be made.</summary>
        public JObject?            CDR              { get; set; }

        /// <summary>Where it stands with the charge detail record: see <see cref="TicketCDRStates"/>.</summary>
        public String?             CDRState         { get; set; }

        /// <summary>Why there is no charge detail record, or why the EMSP has not taken it.</summary>
        public String?             CDRProblem       { get; set; }

        /// <summary>How often the charge detail record was sent and not taken.</summary>
        public Int32               CDRAttempts      { get; set; }

        /// <summary>When it is sent again, where it was not taken.</summary>
        public DateTimeOffset?     NextCDRAttempt   { get; set; }

        /// <summary>When the EMSP took it.</summary>
        public DateTimeOffset?     CDRSent          { get; set; }

        /// <summary>When the EMSP last took a report of its ticket as started on twice that named this use.</summary>
        public DateTimeOffset?     TwiceReported        { get; set; }

        /// <summary>Why the EMSP has not taken that report, or why it is not sent.</summary>
        public String?             TwiceReportProblem   { get; set; }

        /// <summary>How often the report was sent and not taken.</summary>
        public Int32               TwiceReportAttempts  { get; set; }

        /// <summary>When the report is sent, again where it was not taken; null where it is not to be.</summary>
        public DateTimeOffset?     NextTwiceReport      { get; set; }

        /// <summary>The transactions of other stations, and of this one, the same ticket was started with, once this CSMS knew of them: "cs002/T2".</summary>
        public List<String>        UsedAlsoIn       { get; } = [];

        /// <summary>Whether it was started with the full id of the ticket.</summary>
        public Boolean             HasFullId
            => TicketIds.IsFull(IdToken);

        /// <summary>What every use of the ticket names: the first 20 characters of its id.</summary>
        public String              ShortId
            => TicketIds.ShortOf(IdToken);

        /// <summary>The transaction, as one name: "cs001/T1".</summary>
        public String              Key
            => KeyOf(Station, TransactionId);

        /// <summary>What was charged so far, in Wh.</summary>
        public Decimal             EnergyWh
            => MeterStartWh is Decimal start && MeterStopWh is Decimal stop && stop > start
                   ? stop - start
                   : 0;

        #endregion

        #region Constructor(s)

        public TicketUse(String          Station,
                         String          TransactionId,
                         String          Protocol,
                         String          IdToken,
                         DateTimeOffset  Seen,
                         DateTimeOffset  Started)
        {

            this.Station        = Station;
            this.TransactionId  = TransactionId;
            this.Protocol       = Protocol;
            this.IdToken        = IdToken;
            this.Seen           = Seen;
            this.Started        = Started;

        }

        #endregion


        #region (static) KeyOf(Station, TransactionId)

        /// <summary>
        /// A transaction of a station, as one name: transactions are numbered
        /// by the station they are of.
        /// </summary>
        public static String KeyOf(String Station, String TransactionId)
            => $"{Station}/{TransactionId}";

        #endregion

        #region AddSample(Sample)

        /// <summary>
        /// A reading of the meter, the latest the reading it ended at, while
        /// there is no other.
        /// </summary>
        public void AddSample(ChargeSample Sample)
        {
            if (Samples.Count < MaxSamples)
                Samples.Add(Sample);
        }

        #endregion


        #region ToJSON(WithEvidence = true)

        /// <summary>
        /// The use as it is written to disk and shown on a page; the evidence,
        /// which is the ticket with its signatures, only where asked for.
        /// </summary>
        public JObject ToJSON(Boolean WithEvidence = true)
        {

            var json = new JObject(
                           new JProperty("station",        Station),
                           new JProperty("transactionId",  TransactionId),
                           new JProperty("protocol",       Protocol),
                           new JProperty("idToken",        IdToken),
                           new JProperty("seen",           Seen.   ToString("o")),
                           new JProperty("started",        Started.ToString("o")),
                           new JProperty("offline",        Offline),
                           new JProperty("energyWh",       EnergyWh)
                       );

            if (EMSP           is not null) json.Add("emsp",           EMSP);
            if (EVSEId         is not null) json.Add("evse",           EVSEId.Value);
            if (ConnectorId    is not null) json.Add("connector",      ConnectorId.Value);
            if (Limits         is not null) json.Add("limits",         Limits.DeepClone());
            if (MeterStartWh   is not null) json.Add("meterStartWh",   MeterStartWh.Value);
            if (MeterStopWh    is not null) json.Add("meterStopWh",    MeterStopWh.Value);
            if (Ended          is not null) json.Add("ended",          Ended.Value.ToString("o"));
            if (StoppedReason  is not null) json.Add("stoppedReason",  StoppedReason);
            if (CDRState       is not null) json.Add("cdrState",       CDRState);
            if (CDRProblem     is not null) json.Add("cdrProblem",     CDRProblem);
            if (CDRAttempts    > 0)         json.Add("cdrAttempts",    CDRAttempts);
            if (NextCDRAttempt is not null) json.Add("nextCDRAttempt", NextCDRAttempt.Value.ToString("o"));
            if (CDRSent        is not null) json.Add("cdrSent",        CDRSent.Value.ToString("o"));
            if (CDR            is not null) json.Add("cdr",            CDR.DeepClone());
            if (UsedAlsoIn.Count > 0)       json.Add("usedAlsoIn",     new JArray(UsedAlsoIn));

            if (TwiceReported       is not null) json.Add("twiceReported",        TwiceReported.  Value.ToString("o"));
            if (TwiceReportProblem  is not null) json.Add("twiceReportProblem",   TwiceReportProblem);
            if (TwiceReportAttempts > 0)         json.Add("twiceReportAttempts",  TwiceReportAttempts);
            if (NextTwiceReport     is not null) json.Add("nextTwiceReport",      NextTwiceReport.Value.ToString("o"));

            if (WithEvidence && Evidence is not null)
                json.Add("evidence", Evidence.DeepClone());

            if (SignedMeterData is not null) json.Add("signedMeterData", SignedMeterData);
            if (MeterPublicKey  is not null) json.Add("meterPublicKey",  MeterPublicKey);

            if (TariffChanges.Count > 0)
                json.Add("tariffChanges", new JArray(TariffChanges.Select(change => change.ToJSON())));

            if (Samples.Count > 0)
                json.Add("samples", new JArray(Samples.Select(sample => {
                                        var entry = new JArray(sample.At.ToString("o"), sample.EnergyWh);
                                        if (sample.Charging is Boolean charging)
                                            entry.Add(charging);
                                        return entry;
                                    })));

            return json;

        }

        #endregion

        #region (static) TryParse(JSON, out Use)

        /// <summary>
        /// A use as it was written to disk; false for anything that is not
        /// one.
        /// </summary>
        public static Boolean TryParse(JObject JSON, out TicketUse? Use)
        {

            Use = null;

            var station        = JSON.Value<String>("station");
            var transactionId  = JSON.Value<String>("transactionId");
            var protocol       = JSON.Value<String>("protocol");
            var idToken        = JSON.Value<String>("idToken");

            if (String.IsNullOrEmpty(station)       ||
                String.IsNullOrEmpty(transactionId) ||
                protocol is not ("ocpp2.1" or "ocpp1.6") ||
                !(TicketIds.IsFull(idToken) || TicketIds.IsShort(idToken)) ||
                !Timestamp(JSON, "seen",    out var seen) ||
                !Timestamp(JSON, "started", out var started))
            {
                return false;
            }

            Use = new TicketUse(station, transactionId, protocol, idToken!, seen!.Value, started!.Value) {
                      EMSP           = JSON.Value<String>("emsp"),
                      Offline        = JSON.Value<Boolean?>("offline") ?? false,
                      Limits         = JSON["limits"]   as JObject,
                      Evidence       = JSON["evidence"] as JObject,
                      MeterStartWh   = JSON.Value<Decimal?>("meterStartWh"),
                      MeterStopWh    = JSON.Value<Decimal?>("meterStopWh"),
                      StoppedReason  = JSON.Value<String>("stoppedReason"),
                      CDR            = JSON["cdr"]      as JObject,
                      CDRState       = JSON.Value<String>("cdrState"),
                      CDRProblem     = JSON.Value<String>("cdrProblem"),
                      CDRAttempts    = JSON.Value<Int32?>("cdrAttempts") ?? 0,

                      TwiceReportProblem   = JSON.Value<String>("twiceReportProblem"),
                      TwiceReportAttempts  = JSON.Value<Int32?>("twiceReportAttempts") ?? 0,

                      SignedMeterData      = JSON.Value<String>("signedMeterData"),
                      MeterPublicKey       = JSON.Value<String>("meterPublicKey")
                  };

            // A change that cannot be read is left out, not the use.
            foreach (var entry in (JSON["tariffChanges"] as JArray ?? []).OfType<JObject>())
                if (WebPaymentTariffChange.TryParse(entry, out var change))
                    Use.TariffChanges.Add(change!);

            if (JSON["evse"]?.Type == JTokenType.Integer && JSON.Value<Int64>("evse") is >= 1 and <= UInt16.MaxValue)
                Use.EVSEId = (UInt16) JSON.Value<Int64>("evse");

            if (JSON["connector"]?.Type == JTokenType.Integer && JSON.Value<Int64>("connector") is >= 1 and <= Byte.MaxValue)
                Use.ConnectorId = (Byte) JSON.Value<Int64>("connector");

            Use.Ended           = Timestamp(JSON, "ended",          out var ended)   ? ended   : null;
            Use.NextCDRAttempt  = Timestamp(JSON, "nextCDRAttempt", out var next)    ? next    : null;
            Use.CDRSent         = Timestamp(JSON, "cdrSent",        out var sent)    ? sent    : null;
            Use.TwiceReported   = Timestamp(JSON, "twiceReported",  out var told)    ? told    : null;
            Use.NextTwiceReport = Timestamp(JSON, "nextTwiceReport", out var tell)   ? tell    : null;

            foreach (var other in (JSON["usedAlsoIn"] as JArray ?? []).Where(entry => entry.Type == JTokenType.String))
                Use.UsedAlsoIn.Add(other.Value<String>()!);

            // A reading that cannot be read is left out, not the use.
            foreach (var entry in (JSON["samples"] as JArray ?? []).OfType<JArray>())
                if (entry.Count >= 2                                      &&
                    entry[0].Type == JTokenType.String                    &&
                    DateTimeOffset.TryParse(entry[0].Value<String>(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) &&
                    entry[1].Type is JTokenType.Integer or JTokenType.Float)
                {
                    Use.AddSample(new ChargeSample(at,
                                                   entry[1].Value<Decimal>(),
                                                   entry.Count >= 3 && entry[2].Type == JTokenType.Boolean ? entry[2].Value<Boolean>() : null));
                }

            return true;

        }

        private static Boolean Timestamp(JObject JSON, String Name, out DateTimeOffset? Value)
        {

            Value = null;

            if (JSON.Value<String>(Name) is String text &&
                DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var timestamp))
            {
                Value = timestamp;
                return true;
            }

            return false;

        }

        #endregion

    }


    /// <summary>
    /// Where a use of a ticket stands with its charge detail record.
    /// </summary>
    public static class TicketCDRStates
    {

        /// <summary>Made, and not yet taken by the EMSP: it is sent again.</summary>
        public const String  Pending  = "pending";

        /// <summary>The EMSP took it.</summary>
        public const String  Sent     = "sent";

        /// <summary>None could be made, or nobody to send it to: see the problem.</summary>
        public const String  None     = "none";

    }

}
