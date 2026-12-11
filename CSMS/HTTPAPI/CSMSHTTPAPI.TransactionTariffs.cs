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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The part of the JSON API that gives a charge paid for on the payment
    /// page another tariff while it runs (ChangeTransactionTariff of OCPP 2.1).
    /// </summary>
    /// <remarks>
    /// | | |
    /// |---|---|
    /// | <c>GET v1/transactions</c> | the charges paid for on the payment page that run - each with the tariff it is under, the tariffs it was given and whether it can be given another -, and the tariffs of OCPI of this CSMS that may be given, at the permission to read the stations |
    /// | <c>POST v1/transactions/{station}/{transactionId}/tariff</c> | <c>{"tariffId": "..."}</c>, a tariff of OCPI 2.3.0 of this CSMS: the charge is given it, answered once the station said whether it took it - 200 where it did, 409 where not, with why (see <see cref="TransactionTariffChange"/>); 404 where no such charge runs or there is no such tariff |
    /// <para>
    /// A tariff is given at the permission to run the stations: it is
    /// operating a charge, as stopping one is.
    /// </para>
    /// </remarks>
    public partial class CSMSHTTPAPI
    {

        #region (private) RegisterTransactionTariffRoutes()

        private void RegisterTransactionTariffRoutes()
        {

            AddHandler(HTTPPath.Root + "v1/transactions",                                   GetTransactions,        HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "v1/transactions/{station}/{transactionId}/tariff",  PostTransactionTariff,  HTTPMethod.POST);

        }

        #endregion

        #region (private) GetTransactions(Request)

        /// <summary>
        /// GET /api/v1/transactions.
        /// </summary>
        private Task<HTTPResponse> GetTransactions(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(CSMSAccess.Stations), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, CSMS.ChargesUnderWayJSON()));

        }

        #endregion

        #region (private) PostTransactionTariff(Request)

        /// <summary>
        /// POST /api/v1/transactions/{station}/{transactionId}/tariff.
        /// </summary>
        private async Task<HTTPResponse> PostTransactionTariff(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Run(CSMSAccess.Stations), true, out var user, out var refused))
                return refused;

            var station        = Request.ParsedURLParameters.ElementAtOrDefault(0)?.Trim() ?? "";
            var transactionId  = Request.ParsedURLParameters.ElementAtOrDefault(1)?.Trim() ?? "";

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return errorResponse;

            if (json["tariffId"] is not JValue { Type: JTokenType.String } token ||
                token.Value<String>() is not String tariffId                     ||
                String.IsNullOrWhiteSpace(tariffId))
            {
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "'tariffId' is the id of a tariff of OCPI 2.3.0 of this CSMS.");
            }

            var outcome = await CSMS.ChangeTransactionTariff(station, transactionId, tariffId.Trim(), user.Id.ToString());

            return outcome.Status is "NotCharging" or "UnknownTariff"
                       ? ErrorJSON   (Request, HTTPStatusCode.NotFound, outcome.Description)
                       : JSONResponse(Request, outcome.Taken ? HTTPStatusCode.OK : HTTPStatusCode.Conflict, outcome.ToJSON());

        }

        #endregion

    }

}
