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

using cloud.charging.open.CSMS.WebPayments;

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
        /// The most a webhook of a payment provider may be.
        /// </summary>
        public const           UInt32    MaxWebhookSize  = 64 * 1024;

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

            AddHandler(HTTPPath.Root + "check",                  PostCheck,    HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "sessions/{id}",          GetSession,   HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "sessions/{id}/pay",      PostPay,      HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "sessions/{id}/stop",     PostStop,     HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "sessions/{id}/receipt",  GetReceipt,   HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "sessions/{id}/receipt/{format}",  GetReceiptFile,  HTTPMethod.GET);

            // Paying in steps with GNU Taler (EV Taler).
            AddHandler(HTTPPath.Root + "sessions/{id}/evtaler",         GetEVTalerOptions,  HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "sessions/{id}/evtaler",         PostEVTaler,        HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "sessions/{id}/evtaler/events",  GetEVTalerEvents,   HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "sessions/{id}/evtaler/stop",    PostEVTalerStop,    HTTPMethod.POST);

            // What the payment provider says, signed.
            AddHandler(HTTPPath.Root + "webhooks/{provider}",    PostWebhook,  HTTPMethod.POST);

            // The page of the payment provider of the test bench, and what it
            // is told - only where the file names that provider.
            if (CSMS.WebPaymentProvider is FakeWebPaymentProvider)
            {
                AddHandler(HTTPPath.Root + "psp/fake/{payment}",  GetFakePayment,   HTTPMethod.GET);
                AddHandler(HTTPPath.Root + "psp/fake/{payment}",  PostFakePayment,  HTTPMethod.POST);
            }

            if (CSMS.Frontend.TryGet(IndexFile, out _))
            {

                var pageAPI  = HTTPServer.AddHTTPAPI(
                                   HTTPAPICreator: (httpServer, path) => new HTTPAPI(
                                                                             httpServer,
                                                                             RootPath:                  path,
                                                                             LoggingPath:               CSMS.AccountsPath,
                                                                             RegisterWithinHTTPServer:  false
                                                                         )
                               );

                var page     = pageAPI.MapSinglePageApplication(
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

                // The same addresses for an app: what the page would be told,
                // as JSON, where JSON is asked for rather than HTML.
                pageAPI.AddHandler(HTTPPath.Root + "p/{payId}/{evseId}",
                                   request => WantsJSON(request) ? GetCheck(request) : page.HandleAsync(request),
                                   HTTPMethod.GET);

                pageAPI.AddHandler(HTTPPath.Root + "s/{id}",
                                   request => WantsJSON(request) ? GetSession(request) : page.HandleAsync(request),
                                   HTTPMethod.GET);

            }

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

        #region (private) GetCheck(Request)

        /// <summary>
        /// GET /p/{payId}/{evseId}?totp=... with "Accept: application/json":
        /// the address of the QR code, read by an app - what POST /api/check
        /// answers, and where to go on from there.
        /// </summary>
        private Task<HTTPResponse> GetCheck(HTTPRequest Request)
        {

            var answer = CSMS.CheckWebPayment(
                             Parameter(Request, 0),
                             Parameter(Request, 1),
                             Request.QueryString.GetString("totp"),
                             CallerOf(Request)
                         );

            if (answer.Ok && answer.JSON["session"]?.Value<String>() is String session)
                answer.JSON["links"] = LinksOf(session);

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

            return Task.FromResult(
                       Answer(Request, CSMS.WebPaymentSessionOf(Parameter(Request, 0), CallerOf(Request)))
                   );

        }

        #endregion


        #region (private) PostPay(Request)

        /// <summary>
        /// POST /api/sessions/{id}/pay: pay for a charge at the EVSE the
        /// session was opened at. The answer carries where to pay, and the key
        /// that may stop the charge - also as a cookie of this server.
        /// </summary>
        private async Task<HTTPResponse> PostPay(HTTPRequest Request)
        {

            var id             = Parameter(Request, 0);
            var (answer, key)  = await CSMS.PayForWebPayment(id, CallerOf(Request));

            if (!answer.Ok || key is null || id is null)
                return Answer(Request, answer);

            answer.JSON["key"] = key;

            return WithKeyCookie(Request, answer, id, key);

        }

        /// <summary>
        /// The answer, with the key that may stop the charge as a cookie: only
        /// this server's pages may send it, and no script may read it - the
        /// page keeps its own copy, for the link it offers.
        /// </summary>
        private HTTPResponse WithKeyCookie(HTTPRequest       Request,
                                           WebPaymentAnswer  Answer,
                                           String            Session,
                                           String            Key)
        {

            var secure = CSMS.WebPayments.PublicBaseURL?.ToString().StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true;

            return new HTTPResponse.Builder(Request) {
                       HTTPStatusCode  = HTTPStatusCode.OK,
                       ContentType     = HTTPContentType.Application.JSON_UTF8,
                       Content         = Encoding.UTF8.GetBytes(Answer.JSON.ToString(Newtonsoft.Json.Formatting.None)),
                       CacheControl    = "no-store",
                       Connection      = ConnectionType.KeepAlive
                   }.Set("Set-Cookie",              $"{CookieOf(Session)}={Key}; Path=/; Max-Age={(Int32) CSMS.KeepRunningWebPaymentsFor.TotalSeconds}; HttpOnly; SameSite=Strict" + (secure ? "; Secure" : "")).
                     Set("X-Content-Type-Options",  "nosniff").
                     Set("Referrer-Policy",         "no-referrer").
                     AsImmutable;

        }

        #endregion

        #region (private) PostStop(Request)

        /// <summary>
        /// POST /api/sessions/{id}/stop with {"key": "..."} - or the cookie
        /// paying set: stop the charge.
        /// </summary>
        private async Task<HTTPResponse> PostStop(HTTPRequest Request)
        {

            var id   = Parameter(Request, 0);
            var key  = null as String;

            if (Request.HTTPBody is { Length: > 0 } &&
                TryParseJSONObject(Request, out var json, out _))
            {
                key = Text(json["key"]);
            }

            if (String.IsNullOrEmpty(key) && id is not null)
                key = CookieValue(Request, CookieOf(id));

            return Answer(Request, await CSMS.StopWebPayment(id, key, CallerOf(Request)));

        }

        #endregion

        #region (private) GetEVTalerOptions(Request)

        /// <summary>
        /// GET /api/sessions/{id}/evtaler: what an EV Taler session at the EVSE
        /// can be asked for - steps, exchanges and rates, as the roaming network
        /// proves them.
        /// </summary>
        private async Task<HTTPResponse> GetEVTalerOptions(HTTPRequest Request)

            => Answer(Request, await CSMS.EVTalerOptionsOf(Parameter(Request, 0), CallerOf(Request)));

        #endregion

        #region (private) PostEVTaler(Request)

        /// <summary>
        /// POST /api/sessions/{id}/evtaler with {"exchange": "...", "step":
        /// {"quantity": "5", "unit": "kWh"}, "cap": "30.00"}: pay in steps with
        /// GNU Taler at the EVSE the session was opened at. The answer carries
        /// the first offer among its events, and the key that may stop the
        /// session - also as a cookie of this server.
        /// </summary>
        private async Task<HTTPResponse> PostEVTaler(HTTPRequest Request)
        {

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return errorResponse;

            var id             = Parameter(Request, 0);
            var (answer, key)  = await CSMS.StartEVTaler(id, json, CallerOf(Request));

            if (!answer.Ok || key is null || id is null)
                return Answer(Request, answer);

            var events = await CSMS.EVTalerEvents(id, 0, TimeSpan.Zero, CallerOf(Request));

            answer.JSON["key"]     = key;
            answer.JSON["events"]  = events.JSON["events"]?.DeepClone() ?? new JArray();

            return WithKeyCookie(Request, answer, id, key);

        }

        #endregion

        #region (private) GetEVTalerEvents(Request)

        /// <summary>
        /// GET /api/sessions/{id}/evtaler/events?after={n}&amp;timeoutMs={ms}: the
        /// events of the EV Taler session after the n-th, waiting up to the
        /// given time (at most 25 s) for the next one.
        /// </summary>
        private async Task<HTTPResponse> GetEVTalerEvents(HTTPRequest Request)
        {

            var after    = UInt64.TryParse(Request.QueryString.GetString("after"),     out var a) ? a : 0UL;
            var timeout  = Int64. TryParse(Request.QueryString.GetString("timeoutMs"), out var t) ? Math.Clamp(t, 0, (Int64) CSMS.MaxEVTalerEventWait.TotalMilliseconds) : 0L;

            return Answer(Request, await CSMS.EVTalerEvents(Parameter(Request, 0), after, TimeSpan.FromMilliseconds(timeout), CallerOf(Request)));

        }

        #endregion

        #region (private) PostEVTalerStop(Request)

        /// <summary>
        /// POST /api/sessions/{id}/evtaler/stop with {"key": "..."} - or the
        /// cookie the start set: stop the EV Taler session.
        /// </summary>
        private async Task<HTTPResponse> PostEVTalerStop(HTTPRequest Request)
        {

            var id   = Parameter(Request, 0);
            var key  = null as String;

            if (Request.HTTPBody is { Length: > 0 } &&
                TryParseJSONObject(Request, out var json, out _))
            {
                key = Text(json["key"]);
            }

            if (String.IsNullOrEmpty(key) && id is not null)
                key = CookieValue(Request, CookieOf(id));

            return Answer(Request, await CSMS.StopEVTaler(id, key, CallerOf(Request)));

        }

        #endregion

        #region (private) GetReceipt(Request)

        /// <summary>
        /// GET /api/sessions/{id}/receipt: what a charge that ended cost.
        /// </summary>
        private Task<HTTPResponse> GetReceipt(HTTPRequest Request)

            => Task.FromResult(Answer(Request, CSMS.WebPaymentReceipt(Parameter(Request, 0), CallerOf(Request))));

        #endregion

        #region (private) GetReceiptFile(Request)

        /// <summary>
        /// GET /api/sessions/{id}/receipt/ocmf and .../chargy: the document the
        /// meter signed, and the transparency record of Chargy, to be saved and
        /// checked with transparency software. 404 where there is none - for
        /// whatever reason: a file is no page, and says nothing more.
        /// </summary>
        private Task<HTTPResponse> GetReceiptFile(HTTPRequest Request)
        {

            var (refusal, file) = CSMS.WebPaymentReceiptFile(Parameter(Request, 0), Parameter(Request, 1), CallerOf(Request));

            if (refusal?.Reason == WebPaymentReasons.TooMany)
                return Task.FromResult(Answer(Request, refusal));

            if (file is null)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.NotFound, "There is no such file."));

            return Task.FromResult(
                       new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.OK,
                           ContentType     = file.IsJSON ? HTTPContentType.Application.JSON_UTF8 : HTTPContentType.Text.PLAIN,
                           Content         = Encoding.UTF8.GetBytes(file.Content),
                           CacheControl    = "no-store",
                           Connection      = ConnectionType.KeepAlive
                       }.Set("Content-Disposition",     $"attachment; filename=\"{file.FileName}\"").
                         Set("X-Content-Type-Options",  "nosniff").
                         Set("Referrer-Policy",         "no-referrer").
                         AsImmutable
                   );

        }

        #endregion

        #region (private) PostWebhook(Request)

        /// <summary>
        /// POST /api/webhooks/{provider}: what the payment provider says about
        /// a payment - 200 where it was believed, 400 where not.
        /// </summary>
        private async Task<HTTPResponse> PostWebhook(HTTPRequest Request)
        {

            var body = Request.HTTPBody ?? [];

            if (body.Length == 0 || body.Length > MaxWebhookSize)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "invalid");

            var answer = await CSMS.WebPaymentWebhook(Parameter(Request, 0), name => Request.GetHeaderField(name), body);

            return answer.Accepted
                       ? JSONResponse(Request, HTTPStatusCode.OK, new JObject(new JProperty("ok", true)))
                       // What exactly was wrong is in the log, not for whoever tries.
                       : ErrorJSON   (Request, HTTPStatusCode.BadRequest, "invalid");

        }

        #endregion

        #region (private) GetFakePayment(Request) / PostFakePayment(Request)

        /// <summary>
        /// GET /api/psp/fake/{payment}: what the page of the fake provider
        /// asks to be paid.
        /// </summary>
        private Task<HTTPResponse> GetFakePayment(HTTPRequest Request)
        {

            var payment = (CSMS.WebPaymentProvider as FakeWebPaymentProvider)?.Get(Parameter(Request, 0));

            return Task.FromResult(
                       payment is null
                           ? Answer(Request, WebPaymentAnswer.Refused(WebPaymentReasons.Gone))
                           : JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                                 new JProperty("ok",        true),
                                 new JProperty("payment",   payment.Id),
                                 new JProperty("session",   payment.Session),
                                 new JProperty("amount",    payment.Amount),
                                 new JProperty("currency",  payment.Currency),
                                 new JProperty("state",     payment.State)
                             ))
                   );

        }

        /// <summary>
        /// POST /api/psp/fake/{payment} with {"decision": "accept" | "decline"}:
        /// the fake provider says so in a signed webhook, as a real one would,
        /// and the CSMS takes it the way it takes theirs - before this is
        /// answered, so that the page goes on to a charge that is starting.
        /// </summary>
        private async Task<HTTPResponse> PostFakePayment(HTTPRequest Request)
        {

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return errorResponse;

            var provider  = CSMS.WebPaymentProvider as FakeWebPaymentProvider;
            var decision  = Text(json["decision"]);

            if (provider is null || decision is not ("accept" or "decline"))
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"decision\" must be \"accept\" or \"decline\".");

            var payment = provider.Decide(Parameter(Request, 0), decision == "accept");

            if (payment is null)
                return Answer(Request, WebPaymentAnswer.Refused(WebPaymentReasons.Gone));

            var (body, signature) = provider.Webhook(
                                        new WebPaymentEvent(
                                            WebPaymentSession.NewId(),
                                            payment.Id,
                                            decision == "accept" ? WebPaymentEventKind.Authorized : WebPaymentEventKind.Declined,
                                            payment.Amount,
                                            payment.Currency
                                        ),
                                        CSMS.TimeProvider.GetUtcNow()
                                    );

            var session = (await CSMS.WebPaymentWebhook(
                                     provider.Name,
                                     name => name == FakeWebPaymentProvider.SignatureHeader ? signature : null,
                                     body
                                 )).Session;

            return JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                       new JProperty("ok",       session is not null),
                       new JProperty("session",  payment.Session),
                       new JProperty("state",    session is null ? null : WebPaymentSession.StateName(session.State))
                   ));

        }

        #endregion


        #region (private static) Parameter(Request, Index) / CookieOf(Session) / CookieValue(Request, Name)

        private static String? Parameter(HTTPRequest Request, Int32 Index)

            => Request.ParsedURLParameters.Length > Index
                   ? Uri.UnescapeDataString(Request.ParsedURLParameters[Index])
                   : null;

        /// <summary>
        /// The name of the cookie that holds the key of a session.
        /// </summary>
        public static String CookieOf(String Session)
            => "wp_" + Session;

        private static String? CookieValue(HTTPRequest Request, String Name)
        {

            foreach (var crumb in (Request.GetHeaderField("Cookie") ?? "").Split(';'))
            {

                var equals = crumb.IndexOf('=');

                if (equals > 0 && crumb[..equals].Trim() == Name)
                    return crumb[(equals + 1)..].Trim();

            }

            return null;

        }

        #endregion


        #region (internal static) WantsJSON(Request) / LinksOf(Session)

        /// <summary>
        /// Whether the request asks for JSON rather than HTML: an app, not a
        /// browser - which asks for HTML first, and for JSON not at all.
        /// </summary>
        internal static Boolean WantsJSON(HTTPRequest Request)
        {

            Double json = 0;
            Double html = 0;

            foreach (var accept in Request.Accept)
            {

                var main = accept.ContentType?.MediaMainType;
                var sub  = accept.ContentType?.MediaSubType;

                if (main == "application" && sub == "json")
                    json = Math.Max(json, accept.Quality);

                else if (main == "text" && sub == "html")
                    html = Math.Max(html, accept.Quality);

            }

            return json > 0 && json > html;

        }

        /// <summary>
        /// Where an app goes on from a session the page opened.
        /// </summary>
        private static JObject LinksOf(String Session)
        {

            var api = $"{DefaultAPIPath.ToString().TrimEnd('/')}/sessions/{Uri.EscapeDataString(Session)}";

            return new JObject(
                       new JProperty("session",  api),
                       new JProperty("pay",      $"{api}/pay"),
                       new JProperty("evTaler",  $"{api}/evtaler")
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
