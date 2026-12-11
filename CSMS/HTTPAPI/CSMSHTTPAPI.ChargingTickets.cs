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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The part of the JSON API that shows the charging tickets the stations
    /// started on (white paper "Charging Tickets" 0.4, section 10.9).
    /// </summary>
    /// <remarks>
    /// | | |
    /// |---|---|
    /// | <c>GET v1/charging-tickets/uses</c> | every transaction started with a ticket, without its evidence, and how many tickets were started on twice; <c>?twice=true</c>: the tickets started on twice, each with its transactions |
    /// | <c>GET v1/charging-tickets/uses/{station}/{transactionId}</c> | one of them, with its evidence - the ticket and the start request - and its charge detail record; 404 where it is not known |
    /// | <c>GET v1/charging-tickets/issuers</c> | the ticket issuers and status lists of the EMSPs, as this CSMS took them and gives them to its stations - without the certificates and the lists -, and the stations that took them (section 10.11) |
    /// <para>
    /// At the permission to read the roaming: what an EMSP owes for, and is
    /// sent.
    /// </para>
    /// </remarks>
    public partial class CSMSHTTPAPI
    {

        #region (private) RegisterChargingTicketRoutes()

        private void RegisterChargingTicketRoutes()
        {

            var root = HTTPPath.Root + "v1/charging-tickets";

            AddHandler(root + "/uses",                            GetTicketUses,  HTTPMethod.GET);
            AddHandler(root + "/uses/{station}/{transactionId}",  GetTicketUse,   HTTPMethod.GET);
            AddHandler(root + "/issuers",                         GetTicketIssuers, HTTPMethod.GET);

        }

        #endregion

        #region (private) GetTicketUses(Request) / GetTicketUse(Request)

        /// <summary>
        /// GET /api/v1/charging-tickets/uses.
        /// </summary>
        private Task<HTTPResponse> GetTicketUses(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(CSMSAccess.Roaming), false, out _, out var refused))
                return Task.FromResult(refused);

            var twice = Request.QueryString.GetString("twice");

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, CSMS.TicketUsesJSON(OnlyTwice: twice is "true" or "1")));

        }

        /// <summary>
        /// GET /api/v1/charging-tickets/uses/{station}/{transactionId}.
        /// </summary>
        private Task<HTTPResponse> GetTicketUse(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(CSMSAccess.Roaming), false, out _, out var refused))
                return Task.FromResult(refused);

            var station        = Request.ParsedURLParameters.ElementAtOrDefault(0)?.Trim() ?? "";
            var transactionId  = Request.ParsedURLParameters.ElementAtOrDefault(1)?.Trim() ?? "";

            return Task.FromResult(
                       CSMS.TicketUseOf(station, transactionId) is { } use
                           ? JSONResponse(Request, HTTPStatusCode.OK,       use.ToJSON())
                           : ErrorJSON   (Request, HTTPStatusCode.NotFound, $"No transaction '{transactionId}' of '{station}' was started with a charging ticket this CSMS knows of.")
                   );

        }

        #endregion

        #region (private) GetTicketIssuers(Request)

        /// <summary>
        /// GET /api/v1/charging-tickets/issuers.
        /// </summary>
        private Task<HTTPResponse> GetTicketIssuers(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(CSMSAccess.Roaming), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, CSMS.TicketIssuersJSON()));

        }

        #endregion

    }

}
