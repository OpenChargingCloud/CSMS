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

    }


    /// <summary>
    /// The payment provider of the test bench: it takes no money, and asks
    /// whoever pays, on a page of the payment server, whether the payment went
    /// through - accepted, declined, or no answer at all.
    /// </summary>
    /// <remarks>
    /// Its page and its two calls exist only where the configuration file
    /// names it (<c>"paymentProvider": "fake"</c>); the CSMS says at every
    /// start that it is pretending.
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

        public Task Capture(String PaymentId, Decimal Amount)
        {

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
