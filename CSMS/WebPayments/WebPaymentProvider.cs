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
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// An amount held at a payment provider for a payment session.
    /// </summary>
    /// <param name="PaymentId">The provider's name for it.</param>
    /// <param name="Redirect">Where the phone goes to pay: the provider's page, never this CSMS's.</param>
    public sealed record WebPaymentHold(String  PaymentId,
                                        String  Redirect);


    /// <summary>
    /// What a payment provider can say about a payment.
    /// </summary>
    public enum WebPaymentEventKind
    {

        /// <summary>The money is held: the charge may start.</summary>
        Authorized,

        /// <summary>It was not: no charge.</summary>
        Declined,

        /// <summary>What it cost was taken.</summary>
        Captured,

        /// <summary>What was held was let go of.</summary>
        Cancelled

    }


    /// <summary>
    /// What a payment provider said about a payment, once its signature was
    /// checked.
    /// </summary>
    /// <param name="Id">The provider's name of the event: each is acted on once.</param>
    /// <param name="PaymentId">The payment it is about.</param>
    /// <param name="Kind">What it says.</param>
    /// <param name="Amount">The amount it names, where it names one.</param>
    /// <param name="Currency">Its currency.</param>
    public sealed record WebPaymentEvent(String               Id,
                                         String               PaymentId,
                                         WebPaymentEventKind  Kind,
                                         Decimal?             Amount,
                                         String?              Currency);


    /// <summary>
    /// Who takes the money - section 8 of docs/WebPayment-Concept.md in
    /// CSMSCLI.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>No card ever reaches this CSMS.</b> The phone is sent to the
    /// provider's page with an amount, and the provider says whether it went
    /// through: to <see cref="CSMS.WebPaymentAuthorized"/> or
    /// <see cref="CSMS.WebPaymentDeclined"/>, by whatever way it has of
    /// saying it - a signed webhook, for a real one.
    /// </para>
    /// <para>
    /// A provider that says nothing is a payment that did not go through: the
    /// CSMS gives up on it when its time is up, and cancels the hold.
    /// </para>
    /// </remarks>
    public interface IWebPaymentProvider
    {

        /// <summary>
        /// Its name in the configuration file.
        /// </summary>
        String  Name    { get; }

        /// <summary>
        /// Hold the given amount for the given session.
        /// </summary>
        Task<WebPaymentHold>  Hold    (String Session, Decimal Amount, String Currency);

        /// <summary>
        /// Take the given amount of what was held, and let go of the rest.
        /// </summary>
        Task                  Capture (String PaymentId, Decimal Amount);

        /// <summary>
        /// Let go of what was held.
        /// </summary>
        Task                  Cancel  (String PaymentId);

        /// <summary>
        /// What a webhook of the provider says - where it is one: signed by
        /// the provider, recent, and not seen before. Anything else is an
        /// error, and nothing of it is acted on.
        /// </summary>
        /// <param name="Header">The request's header fields, by name.</param>
        /// <param name="Body">The request's body, as it came.</param>
        /// <param name="Now">The time to judge its age by.</param>
        Boolean TryVerifyWebhook(Func<String, String?>  Header,
                                 Byte[]                 Body,
                                 DateTimeOffset         Now,
                                 out WebPaymentEvent?   Event,
                                 out String?            Error);

    }


    /// <summary>
    /// The payment provider of the test bench: it takes no money, and asks
    /// whoever pays, on a page of the payment server, whether the payment went
    /// through - accepted, declined, or no answer at all.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Its page and its two calls exist only where the configuration file
    /// names it (<c>"paymentProvider": "fake"</c>); the CSMS says at every
    /// start that it is pretending.
    /// </para>
    /// <para>
    /// <b>It says how it went as a real one would:</b> in a webhook, signed
    /// with a secret of its own - made anew at every start, and never
    /// written anywhere -, which the CSMS checks before believing a word of
    /// it. The header is <c>FakePSP-Signature: t=&lt;unix seconds&gt;,v1=&lt;hex
    /// HMAC-SHA256 of "t.body"&gt;</c>, the scheme most providers use; a
    /// webhook older than <see cref="WebhookTolerance"/>, or one seen before,
    /// is turned away.
    /// </para>
    /// </remarks>
    public sealed class FakeWebPaymentProvider : IWebPaymentProvider
    {

        #region Data

        /// <summary>
        /// A payment of the fake provider.
        /// </summary>
        public sealed record FakePayment(String    Id,
                                         String    Session,
                                         Decimal   Amount,
                                         String    Currency,
                                         String    State,
                                         Decimal?  Captured);

        private readonly ConcurrentDictionary<String, FakePayment> payments = new (StringComparer.Ordinal);

        /// <summary>
        /// The header its webhooks are signed in.
        /// </summary>
        public const           String    SignatureHeader   = "FakePSP-Signature";

        /// <summary>
        /// How old a webhook may be, either way.
        /// </summary>
        public static readonly TimeSpan  WebhookTolerance  = TimeSpan.FromMinutes(5);

        private readonly Byte[]                                     secret    = RandomNumberGenerator.GetBytes(32);

        /// <summary>The events acted on, until they are too old to come again.</summary>
        private readonly ConcurrentDictionary<String, DateTimeOffset>  seen      = new (StringComparer.Ordinal);

        #endregion

        #region Properties

        public String  Name
            => Configuration.WebPaymentsConfiguration.FakeProvider;

        /// <summary>
        /// Every payment it was asked for, by its id.
        /// </summary>
        public IReadOnlyDictionary<String, FakePayment>  Payments
            => payments;

        #endregion


        public Task<WebPaymentHold> Hold(String Session, Decimal Amount, String Currency)
        {

            var id = WebPaymentSession.NewId();

            payments[id] = new FakePayment(id, Session, Amount, Currency, "held", null);

            return Task.FromResult(new WebPaymentHold(id, $"/fakepsp/{id}"));

        }

        /// <summary>
        /// How many of the next captures fail, as at a provider that is down
        /// for a while: what the CSMS does then is to be tried somewhere.
        /// </summary>
        public Int32 CapturesToFail
        {
            get => capturesToFail;
            set => capturesToFail = value;
        }

        private Int32 capturesToFail;

        public Task Capture(String PaymentId, Decimal Amount)
        {

            if (Interlocked.Decrement(ref capturesToFail) >= 0)
                return Task.FromException(new HttpRequestException("The payment provider of the test bench is down, as it was told to be."));

            Interlocked.Exchange(ref capturesToFail, 0);

            // A payment of before a restart is not here any more - nor would
            // a real provider's hold be anywhere but at the provider.
            payments.AddOrUpdate(PaymentId,
                                 id       => new FakePayment(id, "", Amount, "", "captured", Amount),
                                 (_, old) => old with { State = "captured", Captured = Amount });

            return Task.CompletedTask;

        }

        public Task Cancel(String PaymentId)
        {

            if (payments.TryGetValue(PaymentId, out var payment))
                payments[PaymentId] = payment with { State = "cancelled" };

            return Task.CompletedTask;

        }

        /// <summary>
        /// A payment, as its page shows it.
        /// </summary>
        public FakePayment? Get(String? PaymentId)

            => PaymentId is not null && payments.TryGetValue(PaymentId, out var payment)
                   ? payment
                   : null;

        #region Webhooks

        /// <summary>
        /// A webhook of this provider, signed: its body and its header.
        /// </summary>
        public (Byte[] Body, String Signature) Webhook(WebPaymentEvent  Event,
                                                       DateTimeOffset   At)
        {

            var json = new JObject(
                           new JProperty("id",        Event.Id),
                           new JProperty("type",      "payment." + Event.Kind.ToString().ToLowerInvariant()),
                           new JProperty("payment",   Event.PaymentId),
                           new JProperty("created",   At.ToUnixTimeSeconds())
                       );

            if (Event.Amount   is Decimal amount)   json["amount"]    = amount;
            if (Event.Currency is String  currency) json["currency"]  = currency;

            var body = Encoding.UTF8.GetBytes(json.ToString(Formatting.None));

            return (body, Sign(body, At));

        }

        /// <summary>
        /// The signature header of a body, as sent at the given time.
        /// </summary>
        public String Sign(Byte[]          Body,
                           DateTimeOffset  At)
        {

            var t = At.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

            return $"t={t},v1={Convert.ToHexString(HMAC(t, Body)).ToLowerInvariant()}";

        }

        private Byte[] HMAC(String  Timestamp,
                            Byte[]  Body)
        {

            var signed = new Byte[Timestamp.Length + 1 + Body.Length];

            Encoding.ASCII.GetBytes(Timestamp, signed);
            signed[Timestamp.Length] = (Byte) '.';
            Body.CopyTo(signed, Timestamp.Length + 1);

            return HMACSHA256.HashData(secret, signed);

        }

        public Boolean TryVerifyWebhook(Func<String, String?>  Header,
                                        Byte[]                 Body,
                                        DateTimeOffset         Now,
                                        out WebPaymentEvent?   Event,
                                        out String?            Error)
        {

            Event  = null;
            Error  = null;

            #region The signature

            String? t   = null;
            var     v1  = new List<Byte[]>();

            foreach (var part in (Header(SignatureHeader) ?? "").Split(','))
            {

                var equals = part.IndexOf('=');

                if (equals <= 0)
                    continue;

                var name   = part[..equals].Trim();
                var value  = part[(equals + 1)..].Trim();

                if (name == "t")
                    t = value;

                // A signature that is not hex is no signature.
                else if (name == "v1" && value.Length == 64)
                {
                    try { v1.Add(Convert.FromHexString(value)); }
                    catch (FormatException) { }
                }

            }

            if (t is null || v1.Count == 0 || !Int64.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out var unix))
            {
                Error = "not signed";
                return false;
            }

            var expected = HMAC(t, Body);

            if (!v1.Any(signature => CryptographicOperations.FixedTimeEquals(signature, expected)))
            {
                Error = "the signature does not match";
                return false;
            }

            DateTimeOffset sent;

            try
            {
                sent = DateTimeOffset.FromUnixTimeSeconds(unix);
            }
            catch (ArgumentOutOfRangeException)
            {
                Error = "too old";
                return false;
            }

            if (sent < Now - WebhookTolerance || sent > Now + WebhookTolerance)
            {
                Error = "too old";
                return false;
            }

            #endregion

            #region What it says

            JObject json;

            try
            {
                using var reader = new JsonTextReader(new StringReader(Encoding.UTF8.GetString(Body))) {
                                       DateParseHandling   = DateParseHandling.None,
                                       FloatParseHandling  = FloatParseHandling.Decimal
                                   };
                json = JObject.Load(reader);
            }
            catch (Exception)
            {
                Error = "not JSON";
                return false;
            }

            var id       = json.Value<String>("id");
            var payment  = json.Value<String>("payment");
            var kind     = json.Value<String>("type") switch {
                               "payment.authorized"  => WebPaymentEventKind.Authorized,
                               "payment.declined"    => WebPaymentEventKind.Declined,
                               "payment.captured"    => WebPaymentEventKind.Captured,
                               "payment.cancelled"   => WebPaymentEventKind.Cancelled,
                               _                     => (WebPaymentEventKind?) null
                           };

            if (String.IsNullOrEmpty(id) || String.IsNullOrEmpty(payment) || kind is null)
            {
                Error = "not an event of a payment";
                return false;
            }

            #endregion

            #region Once only

            foreach (var old in seen.Where(pair => pair.Value < Now - WebhookTolerance * 2).Select(pair => pair.Key).ToArray())
                seen.TryRemove(old, out _);

            if (!seen.TryAdd(id, Now))
            {
                Error = "seen before";
                return false;
            }

            #endregion

            Event = new WebPaymentEvent(
                        id,
                        payment,
                        kind.Value,
                        json["amount"]?.Type is JTokenType.Integer or JTokenType.Float ? json.Value<Decimal>("amount") : null,
                        json.Value<String>("currency")
                    );

            return true;

        }

        #endregion

        /// <summary>
        /// Whoever paid said how it went: true where it went through.
        /// </summary>
        public FakePayment? Decide(String? PaymentId, Boolean Accepted)
        {

            if (PaymentId is null || !payments.TryGetValue(PaymentId, out var payment) || payment.State != "held")
                return null;

            var decided = payment with { State = Accepted ? "authorized" : "declined" };

            payments[PaymentId] = decided;

            return decided;

        }

    }

}
