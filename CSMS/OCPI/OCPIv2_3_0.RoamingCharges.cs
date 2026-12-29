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

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.RoamingCharges;
using cloud.charging.open.CSMS.WebPayments;

using V                       = cloud.charging.open.protocols.OCPIv2_3_0;
using AuthorizationReference  = cloud.charging.open.protocols.OCPI.AuthorizationReference;

#endregion

namespace cloud.charging.open.CSMS.OCPI
{

    /// <summary>
    /// What a transaction a roaming partner pays for is in OCPI 2.3.0: the
    /// session of one started with a card, while it runs, and the charge
    /// detail record of one that ended, whatever it was started with.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Where it was: the location its station stands at, the EVSE
    /// "{station}-{evse}" there and its connector, as the station made them by
    /// saying how they stand (see EVSEStatusChanged). A station at no location
    /// is no place a session can name, and an EVSE without an EVSE ID of eMI3
    /// none a charge detail record can.
    /// </para>
    /// <para>
    /// What it cost: by the tariff the connector names, valid when it started,
    /// settled as a charge paid for on the payment page is.
    /// </para>
    /// </remarks>
    public sealed partial class OCPIv2_3_0
    {

        #region (private records) ChargingPlace / ChargeCost

        /// <summary>
        /// Where a transaction was, as OCPI names it.
        /// </summary>
        private sealed record ChargingPlace(V.Location   Location,
                                            V.EVSE       EVSE,
                                            EVSE_UId     EVSEUId,
                                            V.Connector  Connector);

        /// <summary>
        /// What a transaction cost, up to some moment.
        /// </summary>
        /// <param name="Total">The cost; null where the connector names no tariff.</param>
        /// <param name="Currency">Its currency.</param>
        /// <param name="Periods">Its charging periods: one for each tariff.</param>
        /// <param name="Tariffs">Its tariffs, in the order they held.</param>
        /// <param name="Remark">What there is to say of it.</param>
        private sealed record ChargeCost(V.Price?                         Total,
                                         Currency                         Currency,
                                         IReadOnlyList<V.ChargingPeriod>  Periods,
                                         IReadOnlyList<V.Tariff>          Tariffs,
                                         String?                          Remark);

        #endregion


        #region (static) SessionIdOf(Charge) / CDRIdOf(Charge)

        /// <summary>
        /// The id of the session of a charge of a card: "SES" and the first 32
        /// hexadecimal characters of the SHA-256 of its station and
        /// transaction - the same however often it is made, and within the 36
        /// characters OCPI allows.
        /// </summary>
        public static Session_Id SessionIdOf(CardCharge Charge)
            => Session_Id.Parse("SES" + HashOf(Charge));

        /// <summary>
        /// The id of the charge detail record of a charge of a card, likewise:
        /// "CDR" and the same characters.
        /// </summary>
        public static CDR_Id CDRIdOf(CardCharge Charge)
            => CDR_Id.Parse("CDR" + HashOf(Charge));

        private static String HashOf(RoamingCharge Charge)
            => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Charge.Key)))[..32];

        #endregion

        #region IsAPartner(EMSP)

        /// <summary>
        /// Whether an EMSP - "DE*GDF" - is a partner of this version: one of
        /// the library, or one that connects over a line.
        /// </summary>
        public Boolean IsAPartner(String EMSP)

            => EMSPPartyOf(EMSP) is Party_Idv3 emsp &&
               Partners().Any(partner => partner.Party == emsp);

        #endregion


        #region (private) TryGetPlace(Charge, out Place, out Why)

        /// <summary>
        /// Where a transaction is, as OCPI names it - or why it is nowhere.
        /// </summary>
        private Boolean TryGetPlace(RoamingCharge                             Charge,
                                    [NotNullWhen(true)]  out ChargingPlace?   Place,
                                    [NotNullWhen(false)] out String?          Why)
        {

            Place = null;

            if (Charge.EVSEId is not UInt16 evseId)
            {
                Why = "the station did not name the EVSE";
                return false;
            }

            if (!NetworkingNode_Id.TryParse(Charge.Station, out var station))
            {
                Why = $"'{Charge.Station}' is no name of a charging station";
                return false;
            }

            V.Location? location = null;

            foreach (var locationId in stations.LocationsOf(station))
                if (commonAPI.TryGetLocation(CSMS.PartyId, locationId, out location))
                    break;

            if (location is null)
            {
                Why = $"the station '{Charge.Station}' stands at no location of OCPI {Label}";
                return false;
            }

            if (!EVSE_UId.TryParse(EVSEUIdOf(station, evseId), out var uid) ||
                !location.TryGetEVSE(uid, out var evse))
            {
                Why = $"the location '{location.Id}' has no EVSE '{EVSEUIdOf(station, evseId)}': the station never said how it stands";
                return false;
            }

            var connector = evse.TryGetConnector(Connector_Id.Parse((Charge.ConnectorId ?? 1).ToString()), out var named)
                                ? named
                                : evse.Connectors.FirstOrDefault();

            if (connector is null)
            {
                Why = $"the EVSE '{uid}' has no connector";
                return false;
            }

            Place  = new ChargingPlace(location, evse, uid, connector);
            Why    = null;

            return true;

        }

        #endregion

        #region (private) CostOf(Charge, Place, End)

        /// <summary>
        /// What a transaction cost up to the given moment: by the tariff its
        /// connector named when it started, and each the CSMS gave it while it
        /// ran, from when it held - a charging period of its own each
        /// (ChangeTransactionTariff).
        /// </summary>
        private ChargeCost CostOf(RoamingCharge   Charge,
                                  ChargingPlace   Place,
                                  DateTimeOffset  End)
        {

            var start     = Charge.Started;
            var energyWh  = Charge.EnergyWh;
            var tariff    = TariffOfTheConnector(Place.Connector, start);

            V.ChargingPeriod TheWholeOfIt()

                => V.ChargingPeriod.Create(
                       start,
                       [
                           CDRDimension.ENERGY(WattHour.FromWh(energyWh)),
                           CDRDimension.Create(CDRDimensionType.TIME, Math.Round((Decimal) (End - start).TotalHours, 4))
                       ],
                       tariff?.Id
                   );

            if (tariff is null)
                return new ChargeCost(
                           null,
                           Currency.EUR,
                           [ TheWholeOfIt() ],
                           [],
                           "The connector names no tariff of this operator."
                       );

            var tariffs = new List<(DateTimeOffset From, V.Tariff Tariff)> { (start, tariff) };

            foreach (var change in Charge.TariffChanges)
                if (change.From is DateTimeOffset from && change.Parsed is V.Tariff changed)
                    tariffs.Add((from, changed));

            var timeZone    = TimeZoneInfo.TryFindSystemTimeZoneById(Place.Location.TimeZone ?? "", out var zone) ? zone : TimeZoneInfo.Local;
            var samples     = Charge.Samples.Count > 0 ? Charge.Samples : [ new ChargeSample(start, 0, null), new ChargeSample(End, energyWh, null) ];

            // What its meter signed, where its document verified: the
            // readings a change of the tariff is cut at.
            var signed      = Charge.SignedMeterData is String document
                                  ? CSMS.SignedReadingsOf(document, Charge.MeterPublicKey)
                                  : [];

            var settlement  = WebPaymentSettlement.Settle(tariffs, timeZone, start, End, samples.Concat(signed));

            // A charging period for each tariff, from the reading at its
            // change, in the order they held: the tariff it started under
            // first, the others by when they held - as settled.
            var ordered     = tariffs.Take(1).Concat(tariffs.Skip(1).OrderBy(entry => entry.From)).ToArray();
            var settled     = settlement.Tariffs ?? [];
            var periods     = new List<V.ChargingPeriod>();

            for (var i = 0; i < settled.Count && i < ordered.Length; i++)
                periods.Add(V.ChargingPeriod.Create(
                                settled[i].From,
                                [
                                    CDRDimension.ENERGY(WattHour.FromWh(settled[i].EnergyWh)),
                                    CDRDimension.Create(CDRDimensionType.TIME, Math.Round((Decimal) settled[i].Duration.TotalHours, 4))
                                ],
                                ordered[i].Tariff.Id
                            ));

            return new ChargeCost(
                       new V.Price(
                           settlement.Net,
                           settlement.VAT > 0
                               ? [ new V.TaxAmount(Tax_Id.Parse("VAT"), settlement.VAT) ]
                               : null
                       ),
                       tariff.Currency,
                       periods.Count > 0
                           ? periods
                           : [ TheWholeOfIt() ],
                       tariffs.Select(entry => entry.Tariff).DistinctBy(DefaultTariff.IdOf).ToArray(),
                       settlement.BillingErrors.Count > 0
                           ? "A change of the tariff without a reading the meter signed at it: billed at the lower price."
                           : null
                   );

        }

        #endregion

        #region (private) CDROf(Charge, Id, Token, AuthMethod, SessionId, Reference, out CDR, out Why)

        /// <summary>
        /// The charge detail record of a transaction that ended, as OCPI 2.3.0
        /// writes it. Where its connector names no tariff it cost nothing, said
        /// in its remark.
        /// </summary>
        private Boolean CDROf(RoamingCharge                       Charge,
                              CDR_Id                              Id,
                              V.CDRToken                          Token,
                              V.AuthMethod                        AuthMethod,
                              Session_Id?                         SessionId,
                              AuthorizationReference?             Reference,
                              [NotNullWhen(true)]  out JObject?   CDR,
                              [NotNullWhen(false)] out String?    Why)
        {

            CDR = null;

            if (Charge.Ended is not DateTimeOffset end)
            {
                Why = "it has not ended";
                return false;
            }

            if (!TryGetPlace(Charge, out var place, out Why))
                return false;

            if (place.EVSE.EVSEId is not EVSE_Id evseIdOfeMI3)
            {
                Why = $"the EVSE '{place.EVSEUId}' has no EVSE ID of eMI3, which a charge detail record names";
                return false;
            }

            var start  = Charge.Started;
            var now    = CSMS.TimeProvider.GetUtcNow();

            if (end < start)
                end = start;

            var cost   = CostOf(Charge, place, end);

            CDR        = new V.CDR(

                             CountryCode:             CSMS.PartyId.CountryCode,
                             PartyId:                 CSMS.PartyId.PartyId,
                             Id:                      Id,
                             Start:                   start,
                             End:                     end,
                             CDRToken:                Token,
                             AuthMethod:              AuthMethod,
                             Location:                new V.CDRLocation(
                                                          place.Location.Id,
                                                          place.Location.Address,
                                                          place.Location.City,
                                                          place.Location.Country,
                                                          place.Location.Coordinates,
                                                          place.EVSEUId,
                                                          evseIdOfeMI3,
                                                          place.Connector.Id,
                                                          place.Connector.Standard,
                                                          place.Connector.Format,
                                                          place.Connector.PowerType,
                                                          Name:        place.Location.Name,
                                                          PostalCode:  place.Location.PostalCode,
                                                          State:       place.Location.State
                                                      ),
                             Currency:                cost.Currency,
                             ChargingPeriods:         cost.Periods,
                             TotalCosts:              cost.Total ?? new V.Price(0),
                             TotalEnergy:             WattHour.FromWh(Charge.EnergyWh),
                             TotalTime:               end - start,

                             SessionId:               SessionId,
                             AuthorizationReference:  Reference,
                             Tariffs:                 cost.Tariffs.Count > 0
                                                          ? cost.Tariffs
                                                          : null,
                             Remark:                  cost.Remark,

                             Created:                 now,
                             LastUpdated:             now

                         ).ToJSON();

            Why        = null;

            return true;

        }

        #endregion


        #region (private) TokenOf(Card, out Token, out Why) / AuthMethodOf(Card) / ReferenceOf(Card)

        /// <summary>
        /// A card, as a session and a charge detail record name it: as the
        /// token its partner pushed.
        /// </summary>
        private static Boolean TokenOf(AcceptedCard                          Card,
                                       [NotNullWhen(true)]  out V.CDRToken?  Token,
                                       [NotNullWhen(false)] out String?      Why)
        {

            Token = null;

            if (!CountryCode.TryParse(Card.CountryCode, out var countryCode) ||
                !Party_Id.   TryParse(Card.PartyId,     out var partyId)     ||
                !Token_Id.   TryParse(Card.UID,         out var uid)         ||
                !TokenType.  TryParse(Card.TokenType,   out var type)        ||
                !Contract_Id.TryParse(Card.ContractId,  out var contractId))
            {
                Why = $"the token of its card is none a session or a charge detail record of OCPI {V.Version.String} can name";
                return false;
            }

            Token  = new V.CDRToken(countryCode, partyId, uid, type, contractId);
            Why    = null;

            return true;

        }

        /// <summary>
        /// How a card was decided on: its partner was asked at that moment, or
        /// it was accepted by what its partner had pushed.
        /// </summary>
        private static V.AuthMethod AuthMethodOf(AcceptedCard Card)

            => Card.Asked
                   ? V.AuthMethod.AUTH_REQUEST
                   : V.AuthMethod.WHITELIST;

        private static AuthorizationReference? ReferenceOf(AcceptedCard Card)

            => Card.Reference is String text && AuthorizationReference.TryParse(text, out var reference)
                   ? reference
                   : null;

        #endregion

        #region CardCDR(Charge, out CDR, out Why)

        /// <summary>
        /// The charge detail record of a transaction started with a card, for
        /// the partner the card is of.
        /// </summary>
        /// <param name="Charge">The charge, ended.</param>
        /// <param name="CDR">The charge detail record, as OCPI writes it.</param>
        /// <param name="Why">Why there is none.</param>
        public Boolean CardCDR(CardCharge                         Charge,
                               [NotNullWhen(true)]  out JObject?  CDR,
                               [NotNullWhen(false)] out String?   Why)
        {

            CDR = null;

            return TokenOf(Charge.Card, out var token, out Why) &&
                   CDROf(Charge,
                         CDRIdOf(Charge),
                         token,
                         AuthMethodOf(Charge.Card),

                         // Only a session its partner can know of.
                         Charge.SessionUpdated.HasValue
                             ? SessionIdOf(Charge)
                             : null,

                         ReferenceOf(Charge.Card),
                         out CDR,
                         out Why);

        }

        #endregion

        #region TryGetSession(Charge, LastUpdated, GivenUp, out Session, out Why) / KeepSession(Session)

        /// <summary>
        /// A transaction started with a card as the session it is now: ACTIVE
        /// while it runs, COMPLETED once it ended - or INVALID, where its end
        /// was never heard.
        /// </summary>
        /// <param name="Charge">The charge.</param>
        /// <param name="LastUpdated">When it changed: later than the last time.</param>
        /// <param name="GivenUp">Whether its end is not waited for any more.</param>
        /// <param name="Session">The session.</param>
        /// <param name="Why">Why it is none.</param>
        public Boolean TryGetSession(CardCharge                           Charge,
                                     DateTimeOffset                       LastUpdated,
                                     Boolean                              GivenUp,
                                     [NotNullWhen(true)]  out V.Session?  Session,
                                     [NotNullWhen(false)] out String?     Why)
        {

            Session = null;

            if (!TokenOf    (Charge.Card, out var token, out Why) ||
                !TryGetPlace(Charge,      out var place, out Why))
            {
                return false;
            }

            // Up to what the station said last: not to now, as a station that
            // was offline tells of what is long over.
            var until   = Charge.Ended ?? Charge.Samples.Select(sample => sample.At).Append(Charge.Started).Max();

            if (until < Charge.Started)
                until   = Charge.Started;

            var cost    = CostOf(Charge, place, until);

            Session     = new V.Session(

                              CountryCode:             CSMS.PartyId.CountryCode,
                              PartyId:                 CSMS.PartyId.PartyId,
                              Id:                      SessionIdOf(Charge),
                              Start:                   Charge.Started,
                              kWh:                     WattHour.FromWh(Charge.EnergyWh),
                              CDRToken:                token,
                              AuthMethod:              AuthMethodOf(Charge.Card),
                              LocationId:              place.Location.Id,
                              EVSEUId:                 place.EVSEUId,
                              ConnectorId:             place.Connector.Id,
                              Currency:                cost.Currency,
                              Status:                  GivenUp
                                                           ? SessionStatusType.INVALID
                                                           : Charge.Ended.HasValue
                                                                 ? SessionStatusType.COMPLETED
                                                                 : SessionStatusType.ACTIVE,

                              End:                     Charge.Ended.HasValue
                                                           ? until
                                                           : null,
                              AuthorizationReference:  ReferenceOf(Charge.Card),
                              ChargingPeriods:         cost.Periods,
                              TotalCosts:              cost.Total,

                              Created:                 Charge.Seen,
                              LastUpdated:             LastUpdated

                          );

            return true;

        }

        /// <summary>
        /// Keep a session with the others of this operator. The partner of its
        /// token is told by its change (see SessionChanged), over its line or
        /// over HTTP.
        /// </summary>
        /// <returns>Why it is not kept, or null where it is.</returns>
        public async Task<String?> KeepSession(V.Session Session)
        {

            var result = await commonAPI.AddOrUpdateSession(Session);

            return result.IsSuccess
                       ? null
                       : result.ErrorResponse ?? "the library did not say why";

        }

        #endregion

    }

}
