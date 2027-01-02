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

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.CSMS.RoamingCharges
{

    #region AcceptedCard

    /// <summary>
    /// A card of a roaming partner that was accepted: whose it is, as the token
    /// says its partner pushed, and how it was decided on.
    /// </summary>
    /// <param name="Version">The version of OCPI its partner pushed it over: "2.3.0".</param>
    /// <param name="CountryCode">The country of its partner.</param>
    /// <param name="PartyId">The party of its partner in that country.</param>
    /// <param name="UID">Its uid, as its partner writes it.</param>
    /// <param name="TokenType">What it is to its partner: "RFID".</param>
    /// <param name="ContractId">The contract it charges on.</param>
    /// <param name="Asked">Whether its partner was asked of it, and allowed it - and not decided on by what was pushed.</param>
    /// <param name="Reference">What its partner calls that permission, to be named in the session and the charge detail record; null where it gave none.</param>
    public sealed record AcceptedCard(String   Version,
                                      String   CountryCode,
                                      String   PartyId,
                                      String   UID,
                                      String   TokenType,
                                      String   ContractId,
                                      Boolean  Asked,
                                      String?  Reference)
    {

        /// <summary>
        /// Its partner: "DE*GDF".
        /// </summary>
        public String  EMSP
            => $"{CountryCode}*{PartyId}";

        /// <summary>
        /// The card a token of a partner is.
        /// </summary>
        /// <param name="Version">The version of OCPI it was pushed over.</param>
        /// <param name="Token">The token, as OCPI writes it.</param>
        /// <param name="Asked">Whether its partner was asked of it.</param>
        /// <param name="Reference">What its partner calls its permission.</param>
        public static AcceptedCard Of(String   Version,
                                      JObject  Token,
                                      Boolean  Asked,
                                      String?  Reference)

            => new (Version,
                    Token.Value<String>("country_code") ?? "",
                    Token.Value<String>("party_id")     ?? "",
                    Token.Value<String>("uid")          ?? "",
                    Token.Value<String>("type")         ?? "RFID",

                    // "auth_id" in OCPI 2.1.1.
                    Token.Value<String>("contract_id")  ?? Token.Value<String>("auth_id") ?? "",
                    Asked,
                    Reference);

        /// <summary>
        /// Whether a token is that of this card.
        /// </summary>
        public Boolean IsOf(String   Version,
                            JObject  Token)

            => this.Version == Version                               &&
               CountryCode  == Token.Value<String>("country_code")   &&
               PartyId      == Token.Value<String>("party_id")       &&
               UID          == Token.Value<String>("uid");

    }

    #endregion


    /// <summary>
    /// One transaction at a charging station of this CSMS started with a card
    /// of a roaming partner: a session of OCPI while it runs, and the charge
    /// detail record its partner is sent once it ended.
    /// </summary>
    public sealed class CardCharge : RoamingCharge
    {

        #region Properties

        /// <summary>The card it was started with.</summary>
        public AcceptedCard     Card             { get; }

        /// <summary>When its session was last told: null where it never was.</summary>
        public DateTimeOffset?  SessionUpdated   { get; set; }

        /// <summary>Why it is no session; null where it is one.</summary>
        public String?          SessionProblem   { get; set; }

        /// <summary>Whether the station said something since its session was told. Not written down: an end not settled is taken up again anyway.</summary>
        internal Boolean        SessionOutdated  { get; set; }

        /// <summary>When its session is told again at the earliest, while it runs.</summary>
        internal DateTimeOffset?  NextSession    { get; set; }

        #endregion

        #region Constructor(s)

        public CardCharge(String          Station,
                          String          TransactionId,
                          String          Protocol,
                          AcceptedCard    Card,
                          DateTimeOffset  Seen,
                          DateTimeOffset  Started)

            : base(Station,
                   TransactionId,
                   Protocol,
                   Seen,
                   Started)

        {

            this.Card  = Card;
            this.EMSP  = Card.EMSP;

        }

        #endregion


        #region ToJSON(WithDetails = true)

        /// <summary>
        /// The charge as it is written to disk and shown on a page; what its
        /// meter said only where asked for.
        /// </summary>
        public JObject ToJSON(Boolean WithDetails = true)
        {

            var json = new JObject(
                           new JProperty("station",        Station),
                           new JProperty("transactionId",  TransactionId),
                           new JProperty("protocol",       Protocol),
                           new JProperty("card",           new JObject(
                               new JProperty("ocpi",         Card.Version),
                               new JProperty("countryCode",  Card.CountryCode),
                               new JProperty("partyId",      Card.PartyId),
                               new JProperty("uid",          Card.UID),
                               new JProperty("type",         Card.TokenType),
                               new JProperty("contractId",   Card.ContractId),
                               new JProperty("asked",        Card.Asked)
                           )),
                           new JProperty("seen",           Seen.   ToString("o")),
                           new JProperty("started",        Started.ToString("o")),
                           new JProperty("offline",        Offline),
                           new JProperty("energyWh",       EnergyWh)
                       );

            if (Card.Reference is not null) ((JObject) json["card"]!).Add("reference", Card.Reference);

            if (SessionUpdated is not null) json.Add("sessionUpdated",  SessionUpdated.Value.ToString("o"));
            if (SessionProblem is not null) json.Add("sessionProblem",  SessionProblem);

            AddTo(json);

            if (WithDetails)
                AddDetailsTo(json);

            return json;

        }

        #endregion

        #region (static) TryParse(JSON, out Charge)

        /// <summary>
        /// A charge as it was written to disk; false for anything that is not
        /// one.
        /// </summary>
        public static Boolean TryParse(JObject JSON, out CardCharge? Charge)
        {

            Charge = null;

            var station        = JSON.Value<String>("station");
            var transactionId  = JSON.Value<String>("transactionId");
            var protocol       = JSON.Value<String>("protocol");

            if (String.IsNullOrEmpty(station)       ||
                String.IsNullOrEmpty(transactionId) ||
                protocol is not ("ocpp2.1" or "ocpp1.6") ||
                JSON["card"] is not JObject card    ||
                card.Value<String>("ocpi")         is not String version     ||
                card.Value<String>("countryCode")  is not String countryCode ||
                card.Value<String>("partyId")      is not String partyId     ||
                card.Value<String>("uid")          is not String uid         ||
                !Timestamp(JSON, "seen",    out var seen) ||
                !Timestamp(JSON, "started", out var started))
            {
                return false;
            }

            Charge = new CardCharge(
                         station,
                         transactionId,
                         protocol,
                         new AcceptedCard(
                             version,
                             countryCode,
                             partyId,
                             uid,
                             card.Value<String>("type")       ?? "RFID",
                             card.Value<String>("contractId") ?? "",
                             card.Value<Boolean?>("asked")    ?? false,
                             card.Value<String>("reference")
                         ),
                         seen!.Value,
                         started!.Value
                     );

            Charge.ReadFrom(JSON);

            // Whose card it was says who pays.
            Charge.EMSP            = Charge.Card.EMSP;
            Charge.SessionUpdated  = Timestamp(JSON, "sessionUpdated", out var updated) ? updated : null;
            Charge.SessionProblem  = JSON.Value<String>("sessionProblem");

            return true;

        }

        #endregion

    }

}
