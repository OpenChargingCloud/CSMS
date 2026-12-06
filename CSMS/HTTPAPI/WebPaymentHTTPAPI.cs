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
using System.Text;
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The page somebody without a card or a contract pays at: a server of
    /// its own, on a port of its own, with no sign-in behind it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Why a server of its own and not a page of the web interface.</b> The
    /// same reason the charging station's display has one (see KioskHTTPAPI of
    /// the ChargingStation). This page is public by design and opened by any
    /// phone in a car park. On the web interface's server it would share an
    /// origin with the sign-in form, the session cookie and every route of the
    /// administration, and keeping them apart would rest on every route being
    /// correctly gated, for ever. A second listener makes it a property of the
    /// deployment - it can be bound to another address, behind another proxy
    /// - and a port scan can check it.
    /// </para>
    /// <para>
    /// <b>What it can do.</b> Two questions: whether a charge can be sold at
    /// the EVSE of a scanned code, and how the session that opened stands now.
    /// Nothing is changed by either, and there is no sign-in, no cookie and
    /// nothing in a request that is trusted beyond the code it carries.
    /// </para>
    /// <para>
    /// <b>The code is kept out of what lingers.</b> The page's address carries
    /// it until the first answer, and is then replaced by the session's; the
    /// log writes the path without it; and no page sends a referrer anywhere.
    /// </para>
    /// </remarks>
    public class WebPaymentHTTPAPI : HTTPAPI
    {

        #region Data

        /// <summary>
        /// Where this API lives on its server.
        /// </summary>
        public static readonly HTTPPath  DefaultAPIPath  = HTTPPath.Parse("/api");

        /// <summary>
        /// The page of the CSMS's bundle this server hands out: the bundle's
        /// second entry point, beside the web interface's.
        /// </summary>
        public const           String    IndexFile       = "pay.html";

        /// <summary>
        /// The most a question may be sent as, so that a page on the street
        /// cannot be used to hand this CSMS a megabyte.
        /// </summary>
        public const           UInt32    MaxRequestSize  = 4 * 1024;

        /// <summary>
        /// A one-time password in a path or query, wherever it is.
        /// </summary>
        private static readonly Regex    codeInAQuery    = new ("([?&]totp=)[^&#]*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        #endregion

        #region Properties

        /// <summary>
        /// The CSMS this is the payment page of.
        /// </summary>
        public CSMS      CSMS    { get; }

        /// <summary>
        /// Everything that happens inside it.
        /// </summary>
        public EventLog  Log     { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The payment page's API, and its page, on the given (separate) HTTP
        /// server.
        /// </summary>
        /// <param name="HTTPServer">The payment page's server, which is not the web interface's.</param>
        /// <param name="CSMS">The CSMS.</param>
        /// <param name="Log">The event log.</param>
        public WebPaymentHTTPAPI(HTTPServer  HTTPServer,
                                 CSMS        CSMS,
                                 EventLog    Log)

            : base(HTTPServer,
                   RootPath:     DefaultAPIPath,
                   Description:  I18NString.Create("The web payment page of this CSMS"),
                   // Not below the program, which is read-only under systemd: see NodeHTTPAPI.
                   LoggingPath:  CSMS.AccountsPath)

        {

            this.CSMS  = CSMS;
            this.Log   = Log;

            AddHandler(HTTPPath.Root + "check",          PostCheck,    HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "sessions/{id}",  GetSession,   HTTPMethod.GET);

            if (CSMS.Frontend.TryGet(IndexFile, out _))
                HTTPServer.AddHTTPAPI(
                               HTTPAPICreator: (httpServer, path) => new HTTPAPI(
                                                                         httpServer,
                                                                         RootPath:                  path,
                                                                         LoggingPath:               CSMS.AccountsPath,
                                                                         RegisterWithinHTTPServer:  false
                                                                     )
                           ).
                           MapSinglePageApplication(
                               new OnlyThePaymentPage(CSMS.Frontend),
                               new SinglePageAppOptions {
                                   // The same bundle as the web interface, entered
                                   // at its other door. The assets are shared; the
                                   // page is not.
                                   IndexFile        = IndexFile,
                                   IndexTransform   = html => html.Replace("{{ServerVersion}}", $"v{CSMS.Version}", StringComparison.Ordinal),
                                   // Its address carries a one-time password until
                                   // the first answer: no page it links to is told.
                                   SecurityHeaders  = SecurityHeaderOptions.Default with {
                                                          ReferrerPolicy = "no-referrer"
                                                      }
                               }
                           );

            else
                Log.Error($"No payment page to serve ({CSMS.Frontend.Description} has no '{IndexFile}'): the payment API answers, a phone gets nothing.", "webpayment");

        }

        #endregion


        #region (static) WithoutCode(PathAndQuery)

        /// <summary>
        /// A path with its query, without the one-time password in it - as it
        /// may be written to a log.
        /// </summary>
        public static String WithoutCode(String PathAndQuery)
            => codeInAQuery.Replace(PathAndQuery, "$1...");

        #endregion


        #region (private) PostCheck(Request)

        /// <summary>
        /// POST /api/check with {"payId": "...", "evseId": "1", "totp": "..."}:
        /// a code scanned at an EVSE - whether a charge can be sold there now,
        /// and at what price.
        /// </summary>
        private Task<HTTPResponse> PostCheck(HTTPRequest Request)
        {

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            var answer = CSMS.CheckWebPayment(
                             Text(json["payId"]),
                             Text(json["evseId"]),
                             Text(json["totp"]),
                             CallerOf(Request)
                         );

            return Task.FromResult(Answer(Request, answer));

        }

        #endregion

        #region (private) GetSession(Request)

        /// <summary>
        /// GET /api/sessions/{id}: the session a good code opened, as things
        /// stand now.
        /// </summary>
        private Task<HTTPResponse> GetSession(HTTPRequest Request)
        {

            var id = Request.ParsedURLParameters.Length > 0
                         ? Uri.UnescapeDataString(Request.ParsedURLParameters[0])
                         : null;

            return Task.FromResult(
                       Answer(Request, CSMS.WebPaymentSessionOf(id, CallerOf(Request)))
                   );

        }

        #endregion


        #region (private) CallerOf(Request)

        /// <summary>
        /// Who asks, as a key of the rate limit: the client a trusted proxy
        /// names, or the TCP peer - and of IPv6, the /64 it is in, which is what
        /// one client is handed.
        /// </summary>
        private String CallerOf(HTTPRequest Request)
        {

            var address = CSMS.ClientAddressOf(Request)
                              ?? (System.Net.IPAddress.TryParse(Request.RemoteSocket.IPAddress.ToString().Trim('[', ']'), out var peer) ? peer : null);

            if (address is null)
                return Request.RemoteSocket.IPAddress.ToString();

            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                       ? Convert.ToHexString(address.GetAddressBytes(), 0, 8) + "::/64"
                       : address.ToString();

        }

        #endregion

        #region (private static) Text(Token)

        /// <summary>
        /// A string or a number out of the question, as text; null for anything
        /// else.
        /// </summary>
        private static String? Text(JToken? Token)

            => Token?.Type is JTokenType.String or JTokenType.Integer
                   ? Token.ToString()
                   : null;

        #endregion

        #region (private static) TryParseJSONObject(Request, out JSON, out ErrorResponse)

        /// <summary>
        /// The body as a JSON object, or the answer that says why not.
        /// </summary>
        private static Boolean TryParseJSONObject(HTTPRequest                             Request,
                                                  [NotNullWhen(true)]  out JObject?       JSON,
                                                  [NotNullWhen(false)] out HTTPResponse?  ErrorResponse)
        {

            JSON           = null;
            ErrorResponse  = null;

            var body = Request.HTTPBody;

            if (body is null || body.Length == 0)
            {
                ErrorResponse = ErrorJSON(Request, HTTPStatusCode.BadRequest, "A JSON object is expected.");
                return false;
            }

            if (body.Length > MaxRequestSize)
            {
                ErrorResponse = ErrorJSON(Request, HTTPStatusCode.BadRequest, $"At most {MaxRequestSize} bytes, please.");
                return false;
            }

            try
            {
                JSON = JObject.Parse(Encoding.UTF8.GetString(body));
            }
            catch (Exception)
            {
                ErrorResponse = ErrorJSON(Request, HTTPStatusCode.BadRequest, "A JSON object is expected.");
                return false;
            }

            return true;

        }

        #endregion

        #region (private static) Answer(Request, Answer) / JSONResponse(...) / ErrorJSON(...)

        /// <summary>
        /// What the page is told: 200 with "ok" either way - the page is for
        /// people, and a 403 helps no phone, only whoever sweeps the ids -, and
        /// 429 with Retry-After where it was asked too often.
        /// </summary>
        private static HTTPResponse Answer(HTTPRequest       Request,
                                           WebPaymentAnswer  Answer)
        {

            if (Answer.Reason == WebPaymentReasons.TooMany)
            {

                var retryAfter = (Int32) Math.Ceiling((Answer.RetryAfter ?? TimeSpan.FromSeconds(60)).TotalSeconds);

                Answer.JSON["retryAfterSeconds"] = retryAfter;

                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.TooManyRequests,
                           ContentType     = HTTPContentType.Application.JSON_UTF8,
                           Content         = Encoding.UTF8.GetBytes(Answer.JSON.ToString(Newtonsoft.Json.Formatting.None)),
                           CacheControl    = "no-store",
                           Connection      = ConnectionType.KeepAlive
                       }.Set("Retry-After",             retryAfter.ToString()).
                         Set("X-Content-Type-Options",  "nosniff").
                         Set("Referrer-Policy",         "no-referrer").
                         AsImmutable;

            }

            return JSONResponse(Request, HTTPStatusCode.OK, Answer.JSON);

        }

        /// <summary>
        /// A JSON answer that no cache anywhere may keep.
        /// </summary>
        /// <remarks>
        /// "This EVSE is free, at this price" is true now. A proxy holding on
        /// to it for a minute sells a charge at an EVSE somebody else took.
        /// </remarks>
        private static HTTPResponse JSONResponse(HTTPRequest     Request,
                                                 HTTPStatusCode  Status,
                                                 JObject         JSON)

            => new HTTPResponse.Builder(Request) {
                   HTTPStatusCode  = Status,
                   ContentType     = HTTPContentType.Application.JSON_UTF8,
                   Content         = Encoding.UTF8.GetBytes(JSON.ToString(Newtonsoft.Json.Formatting.None)),
                   CacheControl    = "no-store",
                   Connection      = ConnectionType.KeepAlive
               }.Set("X-Content-Type-Options",  "nosniff").
                 Set("Referrer-Policy",         "no-referrer").
                 AsImmutable;

        /// <summary>
        /// One sentence saying what is wrong with the question.
        /// </summary>
        private static HTTPResponse ErrorJSON(HTTPRequest     Request,
                                              HTTPStatusCode  Status,
                                              String          Message)

            => JSONResponse(
                   Request,
                   Status,
                   new JObject(new JProperty("error", Message))
               );

        #endregion


        #region (private sealed class) OnlyThePaymentPage

        /// <summary>
        /// The CSMS's bundle without the web interface in it: its page and its
        /// own scripts and styles are not handed out at this door.
        /// </summary>
        /// <remarks>
        /// Nothing behind them answers here - there is no /api/v1 and no
        /// sign-in on this server -, but a payment page that also serves the
        /// administration's sign-in form invites the question of where it
        /// sends the password, and is a page somebody can be sent to.
        /// </remarks>
        private sealed class OnlyThePaymentPage(IStaticContentSource Bundle) : IStaticContentSource
        {

            public String   Description
                => $"{Bundle.Description}, without the web interface";

            public Boolean  IsImmutable
                => Bundle.IsImmutable;

            public Boolean TryGet(String                               RelativePath,
                                  [NotNullWhen(true)] out StaticFile?  File)
            {

                var path = RelativePath.TrimStart('/');

                if (String.Equals(path, "index.html", StringComparison.OrdinalIgnoreCase) ||
                    path.StartsWith("assets/main.",   StringComparison.OrdinalIgnoreCase))
                {
                    File = null;
                    return false;
                }

                return Bundle.TryGet(RelativePath, out File);

            }

        }

        #endregion

    }

}
