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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The part of the JSON API that shows the transactions started with a card
    /// of a roaming partner (see CSMS.CardCharges.cs).
    /// </summary>
    /// <remarks>
    /// | | |
    /// |---|---|
    /// | <c>GET v1/card-charges</c> | every one, with its session and its charge detail record, without what its meter said |
    /// | <c>GET v1/card-charges/{station}/{transactionId}</c> | one of them, with what its meter said until its record was taken; 404 where it is not known |
    /// <para>
    /// At the permission to read the roaming: what a partner owes for, and is
    /// sent.
    /// </para>
    /// </remarks>
    public partial class CSMSHTTPAPI
    {

        #region (private) RegisterCardChargeRoutes()

        private void RegisterCardChargeRoutes()
        {

            var root = HTTPPath.Root + "v1/card-charges";

            AddHandler(root,                                 GetCardCharges, HTTPMethod.GET);
            AddHandler(root + "/{station}/{transactionId}",  GetCardCharge,  HTTPMethod.GET);

        }

        #endregion

        #region (private) GetCardCharges(Request) / GetCardCharge(Request)

        /// <summary>
        /// GET /api/v1/card-charges.
        /// </summary>
        private Task<HTTPResponse> GetCardCharges(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(CSMSAccess.Roaming), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, CSMS.CardChargesJSON()));

        }

        /// <summary>
        /// GET /api/v1/card-charges/{station}/{transactionId}.
        /// </summary>
        private Task<HTTPResponse> GetCardCharge(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(CSMSAccess.Roaming), false, out _, out var refused))
                return Task.FromResult(refused);

            var station        = Request.ParsedURLParameters.ElementAtOrDefault(0)?.Trim() ?? "";
            var transactionId  = Request.ParsedURLParameters.ElementAtOrDefault(1)?.Trim() ?? "";

            return Task.FromResult(
                       CSMS.CardChargeJSON(station, transactionId) is { } charge
                           ? JSONResponse(Request, HTTPStatusCode.OK,       charge)
                           : ErrorJSON   (Request, HTTPStatusCode.NotFound, $"No transaction '{transactionId}' of '{station}' was started with a card of a roaming partner this CSMS knows of.")
                   );

        }

        #endregion

    }

}
