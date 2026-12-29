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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.OCPPv2_1;
using cloud.charging.open.protocols.OCPPv2_1.CS;
using cloud.charging.open.protocols.OCPPv2_1.CSMS;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.RoamingCharges;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// A charging station's Authorize request - and the card a
    /// TransactionEvent of it names -, answered with what this operator knows
    /// of the card: the tokens its roaming partners pushed, and - where a
    /// partner wants to be asked - what the partner says of it at that
    /// moment, over OCPI.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The OCPP node answers an Authorize by itself with a list of tokens
    /// nothing in this CSMS fills, and with three tokens it accepts for
    /// testing - so every station was told "Invalid" of every real card, and
    /// "Accepted" of three that are nobody's. A TransactionEvent it answers
    /// "Accepted" whatever the card - and a station may start without asking
    /// first, by its cache, by its local list or offline. This takes the place
    /// of both.
    /// </para>
    /// <para>
    /// The cards this operator knows are the ones its roaming partners sent
    /// over OCPI: nothing here issues a token, as a token this operator made
    /// up would be a card nobody is billed for (see OCPIVersion.Tokens). A
    /// card is accepted where a partner's token of that uid is valid and
    /// allowed; what else a partner says of it - blocked, expired, no credit
    /// - is what the station is told.
    /// </para>
    /// <para>
    /// A token's whitelist says whether its partner is to be asked when it is
    /// used - OCPI real-time authorization, the OCPP Authorize turned into a
    /// POST to {uid}/authorize of the partner's tokens module, and its answer
    /// into the station's: NEVER, always, and the card is turned away where
    /// the partner cannot be asked; ALLOWED_OFFLINE, whenever the partner can
    /// be asked, and by what it pushed where it cannot. ALWAYS and ALLOWED
    /// are decided on here, by what the partner pushed. A card no partner
    /// sent is asked of nobody: its uid is not handed to partners it is not
    /// of.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// How long a charging station may go by the answer it was given,
        /// without asking again.
        /// </summary>
        public static readonly TimeSpan  AuthorizationCacheTime        = TimeSpan.FromMinutes(15);

        /// <summary>
        /// How long a roaming partner is given to answer, when it is asked
        /// about a card at the moment it is used: less than a station waits
        /// for its answer.
        /// </summary>
        public static readonly TimeSpan  RealTimeAuthorizationTimeout  = TimeSpan.FromSeconds(10);

        // Until when a station may go by a card having been accepted, and whose
        // it was: the transaction it starts on that answer asks the partner no
        // second time.
        private readonly ConcurrentDictionary<(String Station, String UID), (DateTimeOffset Until, AcceptedCard Card)>  cardsAccepted   = new ();

        #endregion


        #region (private) BuildAuthorization()

        /// <summary>
        /// Have Authorize requests, and the cards of TransactionEvents,
        /// answered with the tokens of the roaming partners - and not by the
        /// stand-ins of the OCPP node.
        /// </summary>
        private void BuildAuthorization()
        {
            csms01.AuthorizeProcessor           = Authorize;
            csms01.TransactionEventIdTokenInfo  = IdTokenInfoOfATransaction;
            BuildAuthorization16();
        }

        #endregion

        #region AuthorizationOf(UID, CancellationToken = default)

        /// <summary>
        /// What this operator says of a card: "Accepted", or the OCPP
        /// authorization status that says why not - asking the partner a
        /// token is of, where its whitelist wants it to be asked.
        /// </summary>
        /// <param name="UID">The card's UID, as a reader reads it.</param>
        /// <param name="CancellationToken">A token to cancel asking a partner.</param>
        /// <returns>The status, who the card is of, where a partner's token says so, and why it was turned away.</returns>
        public async Task<(AuthorizationStatus Status, String? Partner, String? Why)> AuthorizationOf(String             UID,
                                                                                                    CancellationToken  CancellationToken   = default)
        {

            var (status, partner, why, _) = await AuthorizationOf(UID, AskPartners: true, null, CancellationToken);

            return (status, partner, why);

        }

        #endregion

        #region (private) AuthorizationOf(UID, AskPartners, AcceptedBefore, CancellationToken)

        /// <summary>
        /// What this operator says of a card - by what the partners pushed
        /// alone, where none is to be asked - and, where it was accepted, whose
        /// it is and how it was decided on.
        /// </summary>
        /// <param name="UID">The card's UID, as a reader reads it.</param>
        /// <param name="AskPartners">Whether a partner that wants to be asked is.</param>
        /// <param name="AcceptedBefore">The card, where it was accepted a moment ago: it is looked at first, and its partner is not asked of it again.</param>
        /// <param name="CancellationToken">A token to cancel asking a partner.</param>
        private async Task<(AuthorizationStatus Status, String? Partner, String? Why, AcceptedCard? Card)> AuthorizationOf(String             UID,
                                                                                                                         Boolean            AskPartners,
                                                                                                                         AcceptedCard?      AcceptedBefore,
                                                                                                                         CancellationToken  CancellationToken)
        {

            var tokens = ocpiVersions.
                             SelectMany(version => version.Tokens.Select(token => (Version: version, Token: token))).
                             Where     (pushed  => String.Equals(pushed.Token.Value<String>("uid"), UID, StringComparison.OrdinalIgnoreCase)).
                             OrderBy   (pushed  => AcceptedBefore?.IsOf(pushed.Version.Label, pushed.Token) == true ? 0 : 1).
                             ToArray   ();

            if (tokens.Length == 0)
                return (AuthorizationStatus.Unknown, null, "no roaming partner sent a token of that uid", null);

            (AuthorizationStatus Status, String? Partner, String? Why)? refusal = null;

            // Two partners' cards of the same uid are two cards: it charges
            // where one of them lets it.
            foreach (var (version, token) in tokens)
            {

                var countryCode  = token.Value<String>("country_code");
                var partyId      = token.Value<String>("party_id");
                var partner      = $"{countryCode}*{partyId}";
                var whitelist    = token.Value<String>("whitelist");

                var before       = AcceptedBefore?.IsOf(version.Label, token) == true
                                       ? AcceptedBefore
                                       : null;

                var (status, why, asked, reference) = token.Value<Boolean?>("valid") == false
                                                          ? (AuthorizationStatus.Invalid, "its token is not valid", false, null)
                                                          : AskPartners && before is null && (whitelist is "NEVER" or "ALLOWED_OFFLINE")
                                                                ? await AskedOf(version, token, partner, whitelist, CancellationToken)
                                                                : AsPushed(token);

                if (status == AuthorizationStatus.Accepted)
                    return (status, partner, null, before ?? AcceptedCard.Of(version.Label, token, asked, reference));

                refusal ??= (status, partner, why);

            }

            return (refusal!.Value.Status, refusal.Value.Partner, refusal.Value.Why, null);

        }

        #endregion

        #region (private) AskedOf(Version, Token, Partner, Whitelist, CancellationToken)

        /// <summary>
        /// What the partner a token is of says of it now, asked over OCPI - or,
        /// where it cannot be asked, nothing for a token whose whitelist is
        /// NEVER, and what it pushed for one whose whitelist is ALLOWED_OFFLINE.
        /// </summary>
        private async Task<(AuthorizationStatus Status, String? Why, Boolean Asked, String? Reference)> AskedOf(OCPIVersion        Version,
                                                                                                                JObject            Token,
                                                                                                                String             Partner,
                                                                                                                String             Whitelist,
                                                                                                                CancellationToken  CancellationToken)
        {

            var uid = Token.Value<String>("uid") ?? "";

            RealTimeAnswer answer;

            if (!CountryCode.TryParse(Token.Value<String>("country_code") ?? "", out var countryCode) ||
                !Party_Id.   TryParse(Token.Value<String>("party_id")     ?? "", out var partyId))
            {
                answer = new RealTimeAnswer(null, "its token does not say whose it is");
            }
            else
            {
                answer = await Version.AskThePartner(countryCode, partyId, uid, RealTimeAuthorizationTimeout, CancellationToken);
            }

            if (answer.Allowed is String allowed)
            {

                Log.Info($"The card {Masked(uid)} was asked of {Partner} in real time (OCPI {Version.Label}{OverOf(answer)}), which answered {allowed}.", "ocpi", "authorization", "partner");

                var (status, why) = allowed switch {
                           "ALLOWED"      => (AuthorizationStatus.Accepted,           (String?) null),
                           "BLOCKED"      => (AuthorizationStatus.Blocked,            "its partner says it is blocked"),
                           "EXPIRED"      => (AuthorizationStatus.Expired,            "its partner says it has expired"),
                           "NO_CREDIT"    => (AuthorizationStatus.NoCredit,           "its partner says it has no credit"),
                           "NOT_ALLOWED"  => (AuthorizationStatus.NotAtThisLocation,  "its partner does not allow it here"),
                           var other      => (AuthorizationStatus.Invalid,            $"its partner answered '{other}'")
                       };

                return (status, why, true, answer.Reference);

            }

            Log.Notice($"The card {Masked(uid)} could not be asked of {Partner} in real time (OCPI {Version.Label}{OverOf(answer)}): {answer.Why}.", "ocpi", "authorization", "partner");

            return Whitelist == "NEVER"
                       ? (AuthorizationStatus.Unknown, $"its token is its partner's to decide on when it is used (whitelist NEVER), and the partner could not be asked: {answer.Why}", false, null)
                       : AsPushed(Token);

        }

        #endregion

        #region (private static) OverOf(Answer)

        /// <summary>
        /// How a partner was asked, for the log: " over HTTP", " over
        /// ocpi2.2.1cbor" - or nothing, where it was not.
        /// </summary>
        private static String OverOf(OCPI.RealTimeAnswer Answer)

            => Answer.Over is String over
                   ? $" over {over}"
                   : "";

        #endregion

        #region (private static) AsPushed(Token)

        /// <summary>
        /// What a token says of itself, as its partner pushed it.
        /// </summary>
        private static (AuthorizationStatus Status, String? Why, Boolean Asked, String? Reference) AsPushed(JObject Token)

            => Token.Value<String>("status") switch {
                   "ALLOWED" or null  => (AuthorizationStatus.Accepted,  null,                      false, null),
                   "BLOCKED"          => (AuthorizationStatus.Blocked,   "its token is blocked",    false, null),
                   "EXPIRED"          => (AuthorizationStatus.Expired,   "its token has expired",   false, null),
                   "NO_CREDIT"        => (AuthorizationStatus.NoCredit,  "its token has no credit", false, null),
                   var other          => (AuthorizationStatus.Invalid,   $"its token is '{other}'", false, null)
               };

        #endregion

        #region (private) Authorize(Timestamp, Sender, Connection, Request, CancellationToken)

        /// <summary>
        /// A charging station's Authorize request, answered with what the
        /// roaming partners said of the card.
        /// </summary>
        private async Task<AuthorizeResponse> Authorize(DateTimeOffset      Timestamp,
                                                        IEventSender        Sender,
                                                        IMessageConnection  Connection,
                                                        AuthorizeRequest    Request,
                                                        CancellationToken   CancellationToken)

            => new (
                   Request:      Request,
                   IdTokenInfo:  (await IdTokenInfoOf(Request.NetworkPath.Source.ToString(), Request.IdToken, "", CancellationToken)).Info
               );

        #endregion

        #region (private) IdTokenInfoOfATransaction(Request, IdToken, CancellationToken)

        /// <summary>
        /// What a station of OCPP 2.1 is told of the card its TransactionEvent
        /// names: what an Authorize would have told it, so that it stops where
        /// the card is turned away - it may have started without asking.
        /// </summary>
        /// <remarks>
        /// Not of a card that ends a transaction: that asks for nothing. The
        /// station is told what the partners pushed, none of them is asked,
        /// and it is to keep nothing of the answer.
        /// </remarks>
        private async Task<IdTokenInfo> IdTokenInfoOfATransaction(TransactionEventRequest  Request,
                                                                  IdToken                  IdToken,
                                                                  CancellationToken        CancellationToken)
        {

            var now = TimeProvider.GetUtcNow();

            // Nobody's card: a station where everybody may charge at a button,
            // or one that checked a charging ticket itself and started on it
            // (see CSMS.ChargingTickets.cs, which keeps the transaction).
            if (IdToken.Type == IdTokenType.NoAuthorization ||
                IdToken.Type == IdTokenType.ChargingTicket)
            {
                return new IdTokenInfo(
                           Status:               AuthorizationStatus.Accepted,
                           CacheExpiryDateTime:  now
                       );
            }

            if (Request.EventType == TransactionEvents.Ended)
                return new IdTokenInfo(
                           Status:               IsAChargePaidFor(Request.NetworkPath.Source.ToString(), IdToken)
                                                     ? AuthorizationStatus.Accepted
                                                     : (await AuthorizationOf(IdToken.Value.ToString(), AskPartners: false, null, CancellationToken)).Status,
                           CacheExpiryDateTime:  now
                       );

            var station       = Request.NetworkPath.Source.ToString();
            var (info, card)  = await IdTokenInfoOf(station, IdToken, " for a transaction", CancellationToken);

            // From here on its partner pays for it - see CSMS.CardCharges.cs -,
            // save for a card that is shown to stop what another started.
            if (card is not null &&
                Request.TriggerReason != TriggerReason.StopAuthorized &&
                Request.TriggerReason != TriggerReason.Deauthorized)
            {
                StartedWithACard(station, Request.TransactionInfo.Id.ToString(), card);
            }

            return info;

        }

        #endregion

        #region (private) IdTokenInfoOf(Station, IdToken, What, CancellationToken)

        /// <summary>
        /// What a station of OCPP 2.1 is told of a card, said in the log - and
        /// the card, where it was accepted as one of a roaming partner.
        /// </summary>
        /// <param name="Station">The station, by the name it connects under.</param>
        /// <param name="IdToken">The card.</param>
        /// <param name="What">What the station asks for, for the log: "" or " for a transaction".</param>
        /// <param name="CancellationToken">A token to cancel the asking of the partners.</param>
        private async Task<(IdTokenInfo Info, AcceptedCard? Card)> IdTokenInfoOf(String             Station,
                                                                                 IdToken            IdToken,
                                                                                 String             What,
                                                                                 CancellationToken  CancellationToken)
        {

            var uid    = IdToken.Value.ToString();
            var now    = TimeProvider.GetUtcNow();
            var until  = now + AuthorizationCacheTime;

            if (IsAChargePaidFor(Station, IdToken))
                return (new IdTokenInfo(
                            Status:               AuthorizationStatus.Accepted,
                            CacheExpiryDateTime:  until
                        ),
                        null);

            // Accepted at this station a moment ago, and the station may go by
            // that: its partner is not asked again for the transaction started
            // on it - but turned away where it pushed something else since.
            var key            = (Station, uid.ToUpperInvariant());
            var before         = What.Length > 0 && cardsAccepted.TryGetValue(key, out var kept) && kept.Until > now
                                     ? kept
                                     : default;

            var (status, partner, why, card) = await AuthorizationOf(uid, AskPartners: true, before.Card, CancellationToken);

            if (status == AuthorizationStatus.Accepted && card is not null)
            {

                // The very card it was: for as long as it was told then.
                if (card == before.Card)
                    until = before.Until;

                foreach (var (over, accepted) in cardsAccepted)
                    if (accepted.Until <= now)
                        cardsAccepted.TryRemove(over, out _);

                cardsAccepted[key] = (until, card);

                Log.Info  ($"The card {Masked(uid)} at '{Station}' was accepted{What}: a token of {partner}.", "ocpp", "authorization", "station");

            }

            else
            {

                cardsAccepted.TryRemove(key, out _);

                Log.Notice($"The card {Masked(uid)} at '{Station}' was turned away{What} ({status}): " +
                           (partner is null ? why : $"{partner} - {why}") + ".",
                           "ocpp", "authorization", "station");

            }

            return (new IdTokenInfo(
                        Status:               status,
                        CacheExpiryDateTime:  until
                    ),
                    card);

        }

        #endregion

        #region (private) IsAChargePaidFor(Station, IdToken)

        /// <summary>
        /// Whether a token is the one a charge paid for on the payment page was
        /// started with (see CSMS.WebPayments.Charging.cs): this operator's
        /// own, for that station and that charge alone, and no partner's to
        /// judge.
        /// </summary>
        private Boolean IsAChargePaidFor(String   Station,
                                         IdToken  IdToken)

            => IdToken.Type == IdTokenType.Central &&
               (IsWebPaymentToken(Station, IdToken.Value.ToString()) ||
                IsEVTalerToken   (Station, IdToken.Value.ToString()));

        #endregion

        #region (private static) Masked(UID)

        /// <summary>
        /// A UID for the log: its last four characters, which tell two cards
        /// apart and are not the card.
        /// </summary>
        private static String Masked(String UID)

            => UID.Length <= 4
                   ? new String('*', UID.Length)
                   : new String('*', UID.Length - 4) + UID[^4..];

        #endregion

    }

}
