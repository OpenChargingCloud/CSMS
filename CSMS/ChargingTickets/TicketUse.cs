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

using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using cloud.charging.open.CSMS.RoamingCharges;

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
    public sealed class TicketUse : RoamingCharge
    {

        #region Properties

        /// <summary>What the station started it with: the full id of the ticket - also where an idTag of OCPP 1.6 named it with its EMSP -, or in OCPP 1.6 its first 20 characters.</summary>
        public String              IdToken          { get; }

        /// <summary>The limits the station holds it to, as OCPP wrote them.</summary>
        public JObject?            Limits           { get; set; }

        /// <summary>The ticket and the start request, as they came in the customData of the start.</summary>
        public JObject?            Evidence         { get; set; }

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

        #endregion

        #region Constructor(s)

        public TicketUse(String          Station,
                         String          TransactionId,
                         String          Protocol,
                         String          IdToken,
                         DateTimeOffset  Seen,
                         DateTimeOffset  Started)

            : base(Station,
                   TransactionId,
                   Protocol,
                   Seen,
                   Started)

        {

            this.IdToken  = IdToken;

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

            if (Limits is not null)
                json.Add("limits", Limits.DeepClone());

            AddTo(json);

            if (UsedAlsoIn.Count > 0)
                json.Add("usedAlsoIn", new JArray(UsedAlsoIn));

            if (TwiceReported       is not null) json.Add("twiceReported",        TwiceReported.  Value.ToString("o"));
            if (TwiceReportProblem  is not null) json.Add("twiceReportProblem",   TwiceReportProblem);
            if (TwiceReportAttempts > 0)         json.Add("twiceReportAttempts",  TwiceReportAttempts);
            if (NextTwiceReport     is not null) json.Add("nextTwiceReport",      NextTwiceReport.Value.ToString("o"));

            if (WithEvidence && Evidence is not null)
                json.Add("evidence", Evidence.DeepClone());

            AddDetailsTo(json);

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
                      Limits               = JSON["limits"]   as JObject,
                      Evidence             = JSON["evidence"] as JObject,
                      TwiceReportProblem   = JSON.Value<String>("twiceReportProblem"),
                      TwiceReportAttempts  = JSON.Value<Int32?>("twiceReportAttempts") ?? 0
                  };

            Use.ReadFrom(JSON);

            Use.TwiceReported   = Timestamp(JSON, "twiceReported",  out var told)    ? told    : null;
            Use.NextTwiceReport = Timestamp(JSON, "nextTwiceReport", out var tell)   ? tell    : null;

            foreach (var other in (JSON["usedAlsoIn"] as JArray ?? []).Where(entry => entry.Type == JTokenType.String))
                Use.UsedAlsoIn.Add(other.Value<String>()!);

            return true;

        }

        #endregion

    }


    /// <summary>
    /// Where a use of a ticket - or a charge of a card - stands with its charge
    /// detail record.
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
