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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.OCPPv2_1;
using cloud.charging.open.protocols.OCPPv2_1.CS;
using cloud.charging.open.protocols.OCPPv2_1.CSMS;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.CSMS.OCPI;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// A charging station's Authorize request, answered with what this
    /// operator knows of the card: the tokens its roaming partners pushed, and
    /// - where a partner wants to be asked - what the partner says of it at
    /// that moment, over OCPI.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The OCPP node answers an Authorize by itself with a list of tokens
    /// nothing in this CSMS fills, and with three tokens it accepts for
    /// testing - so every station was told "Invalid" of every real card, and
    /// "Accepted" of three that are nobody's. This takes its place.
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

        #endregion


        #region (private) BuildAuthorization()

        /// <summary>
        /// Have Authorize requests answered with the tokens of the roaming
        /// partners - and not by the stand-in of the OCPP node.
        /// </summary>
        private void BuildAuthorization()
        {
            csms01.AuthorizeProcessor = Authorize;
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

            var tokens = ocpiVersions.
                             SelectMany(version => version.Tokens.Select(token => (Version: version, Token: token))).
                             Where     (pushed  => String.Equals(pushed.Token.Value<String>("uid"), UID, StringComparison.OrdinalIgnoreCase)).
                             ToArray   ();

            if (tokens.Length == 0)
                return (AuthorizationStatus.Unknown, null, "no roaming partner sent a token of that uid");

            (AuthorizationStatus Status, String? Partner, String? Why)? refusal = null;

            // Two partners' cards of the same uid are two cards: it charges
            // where one of them lets it.
            foreach (var (version, token) in tokens)
            {

                var countryCode  = token.Value<String>("country_code");
                var partyId      = token.Value<String>("party_id");
                var partner      = $"{countryCode}*{partyId}";
                var whitelist    = token.Value<String>("whitelist");

                var (status, why) = token.Value<Boolean?>("valid") == false
                                        ? (AuthorizationStatus.Invalid, "its token is not valid")
                                        : whitelist is "NEVER" or "ALLOWED_OFFLINE"
                                              ? await AskedOf(version, token, partner, whitelist, CancellationToken)
                                              : AsPushed(token);

                if (status == AuthorizationStatus.Accepted)
                    return (status, partner, null);

                refusal ??= (status, partner, why);

            }

            return refusal!.Value;

        }

        #endregion

        #region (private) AskedOf(Version, Token, Partner, Whitelist, CancellationToken)

        /// <summary>
        /// What the partner a token is of says of it now, asked over OCPI - or,
        /// where it cannot be asked, nothing for a token whose whitelist is
        /// NEVER, and what it pushed for one whose whitelist is ALLOWED_OFFLINE.
        /// </summary>
        private async Task<(AuthorizationStatus Status, String? Why)> AskedOf(OCPIVersion   Version,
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

                return allowed switch {
                           "ALLOWED"      => (AuthorizationStatus.Accepted,           null),
                           "BLOCKED"      => (AuthorizationStatus.Blocked,            "its partner says it is blocked"),
                           "EXPIRED"      => (AuthorizationStatus.Expired,            "its partner says it has expired"),
                           "NO_CREDIT"    => (AuthorizationStatus.NoCredit,           "its partner says it has no credit"),
                           "NOT_ALLOWED"  => (AuthorizationStatus.NotAtThisLocation,  "its partner does not allow it here"),
                           var other      => (AuthorizationStatus.Invalid,            $"its partner answered '{other}'")
                       };

            }

            Log.Notice($"The card {Masked(uid)} could not be asked of {Partner} in real time (OCPI {Version.Label}{OverOf(answer)}): {answer.Why}.", "ocpi", "authorization", "partner");

            return Whitelist == "NEVER"
                       ? (AuthorizationStatus.Unknown, $"its token is its partner's to decide on when it is used (whitelist NEVER), and the partner could not be asked: {answer.Why}")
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
        private static (AuthorizationStatus Status, String? Why) AsPushed(JObject Token)

            => Token.Value<String>("status") switch {
                   "ALLOWED" or null  => (AuthorizationStatus.Accepted,  null),
                   "BLOCKED"          => (AuthorizationStatus.Blocked,   "its token is blocked"),
                   "EXPIRED"          => (AuthorizationStatus.Expired,   "its token has expired"),
                   "NO_CREDIT"        => (AuthorizationStatus.NoCredit,  "its token has no credit"),
                   var other          => (AuthorizationStatus.Invalid,   $"its token is '{other}'")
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
        {

            var station                 = Request.NetworkPath.Source.ToString();
            var uid                     = Request.IdToken.Value.ToString();

            // The token a charge paid for on the payment page was started with
            // (see CSMS.WebPayments.Charging.cs): this operator's own, for that
            // station and that charge alone, and no partner's to judge.
            if (Request.IdToken.Type == IdTokenType.Central && (IsWebPaymentToken(station, uid) || IsEVTalerToken(station, uid)))
                return new AuthorizeResponse(
                           Request:      Request,
                           IdTokenInfo:  new IdTokenInfo(
                                             Status:               AuthorizationStatus.Accepted,
                                             CacheExpiryDateTime:  TimeProvider.GetUtcNow().Add(AuthorizationCacheTime)
                                         )
                       );

            var (status, partner, why)  = await AuthorizationOf(uid, CancellationToken);

            if (status == AuthorizationStatus.Accepted)
                Log.Info  ($"The card {Masked(uid)} at '{station}' was accepted: a token of {partner}.", "ocpp", "authorization", "station");

            else
                Log.Notice($"The card {Masked(uid)} at '{station}' was turned away ({status}): " +
                           (partner is null ? why : $"{partner} - {why}") + ".",
                           "ocpp", "authorization", "station");

            return new AuthorizeResponse(
                       Request:      Request,
                       IdTokenInfo:  new IdTokenInfo(
                                         Status:               status,
                                         CacheExpiryDateTime:  TimeProvider.GetUtcNow().Add(AuthorizationCacheTime)
                                     )
                   );

        }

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
