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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.OCPPv1_6;
using cloud.charging.open.protocols.OCPPv1_6.CP;
using cloud.charging.open.protocols.OCPPv1_6.CS;

using Status21 = cloud.charging.open.protocols.OCPPv2_1.AuthorizationStatus;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The cards of the charging stations of OCPP 1.6, answered as those of
    /// OCPP 2.1 are (CSMS.Authorization.cs): by what the roaming partners
    /// said of them. An OCPP 1.6 station is told of a card twice - when it
    /// asks with an Authorize, and when it starts a transaction with it, which
    /// it may do without asking first, by what it remembers of the card - and
    /// both times by the same answer.
    /// </summary>
    public partial class CSMS
    {

        #region (private) BuildAuthorization16()

        /// <summary>
        /// Have Authorize and StartTransaction requests of OCPP 1.6 answered
        /// with the tokens of the roaming partners - and not by the stand-in of
        /// the OCPP 1.6 node, which accepts every card it starts a transaction
        /// with.
        /// </summary>
        private void BuildAuthorization16()
        {
            csms16.AuthorizeProcessor         = Authorize16;
            csms16.StartTransactionProcessor  = StartTransaction16;
        }

        #endregion

        #region (private) IdTagInfoOf(Station, UID, What, CancellationToken)

        /// <summary>
        /// What a station of OCPP 1.6 is told of a card, said in the log.
        /// </summary>
        private async Task<IdTagInfo> IdTagInfoOf(String             Station,
                                                  String             UID,
                                                  String             What,
                                                  CancellationToken  CancellationToken)
        {

            // The token a charge paid for on the payment page is started with:
            // good at this station, for that charge alone, and no partner's
            // to judge - nor to be kept long in the station's cache.
            if (IsWebPaymentToken(Station, UID))
            {

                Log.Info($"The token of a charge paid for on the payment page was accepted at '{Station}'{What}.", "ocpp", "authorization", "station", "webpayment");

                return new IdTagInfo(
                           Status:      AuthorizationStatus.Accepted,
                           ExpiryDate:  TimeProvider.GetUtcNow().Add(WebPaymentStartTimeout)
                       );

            }

            var (status, partner, why) = await AuthorizationOf(UID, CancellationToken);

            if (status == Status21.Accepted)
                Log.Info  ($"The card {Masked(UID)} at '{Station}' was accepted{What}: a token of {partner}.", "ocpp", "authorization", "station");

            else
                Log.Notice($"The card {Masked(UID)} at '{Station}' was turned away{What} ({status}): " +
                           (partner is null ? why : $"{partner} - {why}") + ".",
                           "ocpp", "authorization", "station");

            return new IdTagInfo(
                       Status:      As16(status),
                       ExpiryDate:  TimeProvider.GetUtcNow().Add(AuthorizationCacheTime)
                   );

        }

        #endregion

        #region (private static) As16(Status)

        /// <summary>
        /// An answer of OCPP 2.1 in the words of OCPP 1.6, which has fewer of
        /// them: a card without credit, or not allowed here, is not valid
        /// there.
        /// </summary>
        private static AuthorizationStatus As16(Status21 Status)

            => Status == Status21.Accepted ? AuthorizationStatus.Accepted
             : Status == Status21.Blocked  ? AuthorizationStatus.Blocked
             : Status == Status21.Expired  ? AuthorizationStatus.Expired
             :                               AuthorizationStatus.Invalid;

        #endregion

        #region (private) Authorize16(Timestamp, Sender, Connection, Request, CancellationToken)

        /// <summary>
        /// A charging station's Authorize request of OCPP 1.6, answered with
        /// what the roaming partners said of the card.
        /// </summary>
        private async Task<AuthorizeResponse> Authorize16(DateTimeOffset      Timestamp,
                                                          IEventSender        Sender,
                                                          IMessageConnection  Connection,
                                                          AuthorizeRequest    Request,
                                                          CancellationToken   CancellationToken)

            => new (
                   Request:    Request,
                   IdTagInfo:  await IdTagInfoOf(Request.NetworkPath.Source.ToString(), Request.IdTag.ToString(), "", CancellationToken)
               );

        #endregion

        #region (private) StartTransaction16(Timestamp, Sender, Connection, Request, CancellationToken)

        /// <summary>
        /// A charging station's StartTransaction request of OCPP 1.6: the
        /// transaction is given its number whatever is said of the card - it
        /// has begun at the station already -, and the station is told of the
        /// card as an Authorize would have told it, so that it stops where the
        /// card is turned away.
        /// </summary>
        private async Task<StartTransactionResponse> StartTransaction16(DateTimeOffset           Timestamp,
                                                                        IEventSender             Sender,
                                                                        IMessageConnection       Connection,
                                                                        StartTransactionRequest  Request,
                                                                        CancellationToken        CancellationToken)

            => new (
                   Request:        Request,
                   TransactionId:  Transaction_Id.NewRandom,
                   IdTagInfo:      await IdTagInfoOf(Request.NetworkPath.Source.ToString(), Request.IdTag.ToString(), " for a transaction", CancellationToken)
               );

        #endregion

    }

}
