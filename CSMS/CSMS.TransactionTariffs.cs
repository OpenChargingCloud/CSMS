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

using System.Globalization;

using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.Configuration;
using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.WebPayments;

using V              = cloud.charging.open.protocols.OCPIv2_3_0;
using OCPPv2_1       = cloud.charging.open.protocols.OCPPv2_1;
using OCPPv2_1_CSMS  = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// What came of giving a charge another tariff.
    /// </summary>
    /// <param name="Taken">Whether the station took it: the charge is settled by it from the change on.</param>
    /// <param name="Status">Accepted, or why not: the station's TariffChangeStatus, or Unchanged, AlreadyAsked, NotCharging, NotOCPP21, NotConnected, OtherCurrency, OtherTaxes, NoAnswer, UnknownTariff.</param>
    /// <param name="Description">What it means, in words.</param>
    public sealed record TransactionTariffChange(Boolean  Taken,
                                                 String   Status,
                                                 String   Description)
    {

        public JObject ToJSON()

            => new (
                   new JProperty("taken",        Taken),
                   new JProperty("status",       Status),
                   new JProperty("description",  Description)
               );

    }


    /// <summary>
    /// Another tariff for a charge paid for on the payment page while it runs:
    /// ChangeTransactionTariff of OCPP 2.1 - by hand, or by itself where the
    /// tariff of its EVSE became cheaper (see <see cref="CheaperTariff"/>).
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Read at the change.</b> The station has its meter sign a reading at
    /// once (OCMF "T") and says so in a TransactionEvent with the trigger
    /// TariffChanged and the id of the new tariff: the new tariff holds from
    /// that moment. Where the meter signed no reading at it, the part around
    /// it is billed at the lower price, a billing error - never worked out
    /// (see <see cref="WebPaymentSettlement"/>).
    /// </para>
    /// <para>
    /// <b>Taken or not.</b> A tariff the station refuses, or does not answer
    /// for, changes nothing: the charge stays at its price, and the log says
    /// why. A tariff of another currency, or whose prices include taxes where
    /// the old ones did not, is not sent at all; neither to a station of OCPP
    /// 1.6, which has no ChangeTransactionTariff.
    /// </para>
    /// <para>
    /// <b>By itself, only cheaper.</b> When a tariff of OCPI is changed, each
    /// charge under way at a station of the payment page whose EVSE now has a
    /// cheaper tariff is given it. A dearer tariff waits for the next charge:
    /// a charge keeps the price it was sold at, unless somebody gives it
    /// another by hand.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region (private) BuildTransactionTariffs()

        /// <summary>
        /// Charges under way are given a tariff of OCPI that became cheaper.
        /// </summary>
        private void BuildTransactionTariffs()
        {

            if (OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault() is OCPIv2_3_0 version)
            {

                // Not in the handler of the change: the stations are asked
                // after it.
                version.CommonAPI.OnTariffAdded   += tariff => { _ = Task.Run(CheaperForTheChargesUnderWay); return Task.CompletedTask; };
                version.CommonAPI.OnTariffChanged += tariff => { _ = Task.Run(CheaperForTheChargesUnderWay); return Task.CompletedTask; };

            }

        }

        #endregion

        #region (internal) CheaperForTheChargesUnderWay()

        /// <summary>
        /// Each charge under way whose EVSE now has a cheaper tariff than the
        /// charge is given it: what came of each that was asked.
        /// </summary>
        internal async Task<TransactionTariffChange[]> CheaperForTheChargesUnderWay()
        {

            if (webPayments.Enabled != true)
                return [];

            WebPaymentSession[] underWay;

            lock (payLock)
                underWay = paySessions.Values.Where(session => session.State == WebPaymentState.Charging &&
                                                               session.TransactionId is not null).
                                              ToArray();

            var asked = await Task.WhenAll(underWay.Select(async session => {

                try
                {

                    if (webPayments.StationsOrNone.FirstOrDefault(candidate => candidate.Station.ToString() == session.Station) is not WebPaymentStation station ||
                        !NetworkingNode_Id.TryParse(session.Station, out var stationId))
                    {
                        return null;
                    }

                    var (_, evse)  = WhereItStands(stationId, session.EVSEId);
                    var now        = TimeProvider.GetUtcNow();

                    V.Tariff? tariffOfTheCharge;

                    lock (payLock)
                        tariffOfTheCharge = TariffOf(session);

                    if (AdHocTariffOf(station, evse, now) is not V.Tariff tariffNow ||
                        tariffOfTheCharge is null                                   ||
                        !CheaperTariff.IsCheaper(tariffNow, tariffOfTheCharge))
                    {
                        return null;
                    }

                    return await ChangeTransactionTariff(session, tariffNow, "cheaper");

                }
                catch (Exception e)
                {
                    Log.Warning($"A cheaper tariff could not be given to the charge at the EVSE {session.EVSEId} of '{session.Station}': {e.Message}", "webpayment", "tariffs", "ocpp");
                    return null;
                }

            }));

            return asked.OfType<TransactionTariffChange>().ToArray();

        }

        #endregion

        #region (internal) ChangeTransactionTariff(Station, TransactionId, TariffId, By)

        /// <summary>
        /// Give the charge paid for on the page that runs as the given
        /// transaction of the station the given tariff of OCPI - by hand.
        /// </summary>
        /// <param name="Station">The station.</param>
        /// <param name="TransactionId">The transaction of the charge at it.</param>
        /// <param name="TariffId">A tariff of OCPI 2.3.0 of this CSMS.</param>
        /// <param name="By">Who asked, for the log.</param>
        internal Task<TransactionTariffChange> ChangeTransactionTariff(String  Station,
                                                                       String  TransactionId,
                                                                       String  TariffId,
                                                                       String  By)
        {

            WebPaymentSession? session;

            lock (payLock)
                session = paySessions.Values.FirstOrDefault(candidate => candidate.Station       == Station &&
                                                                         candidate.TransactionId == TransactionId);

            if (session is null)
                return Task.FromResult(new TransactionTariffChange(false, "NotCharging", $"No charge paid for on the page runs as the transaction '{TransactionId}' of '{Station}'."));

            if (OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault() is not OCPIv2_3_0 version ||
                !Tariff_Id.TryParse(TariffId, out var tariffId)                               ||
                !version.CommonAPI.TryGetTariff(PartyId, tariffId, out var tariff))
            {
                return Task.FromResult(new TransactionTariffChange(false, "UnknownTariff", $"This CSMS has no tariff '{TariffId}' of OCPI 2.3.0."));
            }

            Log.Notice($"'{By}' gives the charge of the transaction '{TransactionId}' of '{Station}' the tariff '{DefaultTariff.IdOf(tariff)}'.", "webpayment", "tariffs", "ocpp", "web");

            return ChangeTransactionTariff(session, tariff, "operator");

        }

        #endregion

        #region (internal) ChangeTransactionTariff(Session, Tariff, Why)

        /// <summary>
        /// Give a charge paid for on the page another tariff while it runs.
        /// </summary>
        /// <param name="Session">Its payment session.</param>
        /// <param name="Tariff">The tariff of OCPI.</param>
        /// <param name="Why">"operator" or "cheaper".</param>
        internal async Task<TransactionTariffChange> ChangeTransactionTariff(WebPaymentSession  Session,
                                                                            V.Tariff           Tariff,
                                                                            String             Why)
        {

            var tariffId  = DefaultTariff.IdOf(Tariff);
            var now       = TimeProvider.GetUtcNow();

            if (!NetworkingNode_Id.TryParse(Session.Station, out var station))
                return new (false, "NotConnected", $"'{Session.Station}' is no station.");

            if (SpeaksOCPP16(station))
                return new (false, "NotOCPP21", $"'{Session.Station}' speaks OCPP 1.6, which has no ChangeTransactionTariff.");

            if (!IsConnected(Session.Station))
                return new (false, "NotConnected", $"'{Session.Station}' is not connected.");

            WebPaymentTariffChange change;

            lock (payLock)
            {

                if (Session.State != WebPaymentState.Charging || Session.TransactionId is null)
                    return new (false, "NotCharging", $"The charge at the EVSE {Session.EVSEId} of '{Session.Station}' does not run.");

                if (TariffOf(Session) is not V.Tariff tariffOfTheCharge)
                    return new (false, "NotCharging", $"The charge at the EVSE {Session.EVSEId} of '{Session.Station}' was paid for without a tariff of OCPI to change.");

                if (DefaultTariff.IdOf(tariffOfTheCharge) == tariffId)
                    return new (false, "Unchanged", $"The charge at the EVSE {Session.EVSEId} of '{Session.Station}' is under the tariff '{tariffId}' already.");

                // Asked already, and not answered yet: once is enough.
                if (Session.TariffChanges.Any(asked => asked.TariffId == tariffId && asked.Accepted is null))
                    return new (false, "AlreadyAsked", $"The station of the charge at the EVSE {Session.EVSEId} of '{Session.Station}' is being asked to take the tariff '{tariffId}' already.");

                if (Tariff.Currency != tariffOfTheCharge.Currency)
                    return new (false, "OtherCurrency", $"The tariff '{tariffId}' is in {Tariff.Currency.ISOCode}, the charge in {tariffOfTheCharge.Currency.ISOCode}.");

                if (Tariff.TaxIncluded != tariffOfTheCharge.TaxIncluded)
                    return new (false, "OtherTaxes", $"The prices of the tariff '{tariffId}' include taxes otherwise than those of the charge.");

                change = new WebPaymentTariffChange(now,
                                                    Why,
                                                    Tariff.ToJSON(),
                                                    AdHocTariff.ToJSON(Tariff, Session.TimeZoneOrUTC, now),
                                                    tariffId);

                // Asked before the station may say it changed.
                Session.TariffChanges.Add(change);

            }

            TransactionTariffChange outcome;

            try
            {

                var response = await csms01.OCPP.OUT.ChangeTransactionTariff(
                                         new OCPPv2_1_CSMS.ChangeTransactionTariffRequest(
                                             SourceRouting.To(station),
                                             OCPPv2_1.Transaction_Id.Parse(Session.TransactionId!),
                                             DefaultTariff.ToOCPP(Tariff),
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                outcome = response.Result.ResultCode != OCPPResultCode.OK
                              ? new (false, "NoAnswer", WhyNot(response.Result))
                              : response.Status == OCPPv2_1.TariffChangeStatus.Accepted
                                    ? new (true, "Accepted", $"The station took the tariff '{tariffId}'.")
                                    : new (false, response.Status.ToString(), $"The station did not take the tariff '{tariffId}'" + WhyRefused(response.StatusInfo));

            }
            catch (Exception e)
            {
                outcome = new (false, "NoAnswer", "it could not be asked: " + e.Message);
            }

            lock (payLock)
            {

                if (outcome.Taken)
                    change.Accepted = TimeProvider.GetUtcNow();
                else
                    Session.TariffChanges.Remove(change);

                SaveWebPayments();

            }

            if (outcome.Taken)
                Log.Info  ($"The charge at the EVSE {Session.EVSEId} of '{Session.Station}' is under the tariff '{tariffId}' from now on ({Why}).", "webpayment", "tariffs", "ocpp");
            else
                Log.Notice($"The charge at the EVSE {Session.EVSEId} of '{Session.Station}' keeps its tariff: {outcome.Status} - {outcome.Description}", "webpayment", "tariffs", "ocpp");

            return outcome;

        }

        #endregion

        #region (private static) WhyRefused(StatusInfo)

        /// <summary>
        /// The end of the sentence saying a tariff was not taken: the reason
        /// code of the station and its own words, as far as it gave them.
        /// </summary>
        private static String WhyRefused(OCPPv2_1.StatusInfo? StatusInfo)
        {

            var reason = StatusInfo?.ReasonCode?.Trim();
            var words  = StatusInfo?.AdditionalInfo?.Trim();

            var end    = String.IsNullOrEmpty(reason) ? "." : $": {reason}.";

            if (String.IsNullOrEmpty(words))
                return end;

            return words[^1] is '.' or '!' or '?'
                       ? $"{end} {words}"
                       : $"{end} {words}.";

        }

        #endregion


        #region (internal) ChargesUnderWayJSON()

        /// <summary>
        /// The charges paid for on the page that run, each with the tariff it
        /// is under and the tariffs it was given, and the tariffs of OCPI that
        /// may be given to one: what the page of the charges under way shows.
        /// </summary>
        internal JObject ChargesUnderWayJSON()
        {

            var now      = TimeProvider.GetUtcNow();
            var charges  = new JArray();

            lock (payLock)
            {

                foreach (var session in paySessions.Values.Where(session => session.State is WebPaymentState.Starting
                                                                                            or WebPaymentState.Charging
                                                                                            or WebPaymentState.Stopping).
                                                           OrderBy(session => session.Started ?? session.Opened))
                {

                    var tariff     = TariffOf(session);
                    var ocpp16     = NetworkingNode_Id.TryParse(session.Station, out var station) && SpeaksOCPP16(station);
                    var connected  = IsConnected(session.Station);

                    var json = new JObject(
                                   new JProperty("station",        session.Station),
                                   new JProperty("evseId",         session.EVSEId),
                                   new JProperty("transactionId",  session.TransactionId),
                                   new JProperty("state",          WebPaymentSession.StateName(session.State)),
                                   new JProperty("started",        session.Started?.ToString("o")),
                                   new JProperty("energyKWh",      Math.Round(session.EnergyWh / 1000m, 3)),
                                   new JProperty("costSoFar",      CostSoFar(session, now)),
                                   new JProperty("currency",       session.Currency),
                                   new JProperty("tariffId",       tariff?.Id.ToString()),
                                   new JProperty("tariffVersion",  tariff is null ? null : DefaultTariff.IdOf(tariff)),
                                   new JProperty("ocppVersion",    ocpp16 ? "1.6" : "2.1"),
                                   new JProperty("connected",      connected),
                                   new JProperty("changes",        new JArray(session.TariffChanges.Select(change => {

                                       var entry = new JObject(
                                                       new JProperty("asked",     change.Asked.ToString("o")),
                                                       new JProperty("why",       change.Why),
                                                       new JProperty("tariffId",  change.TariffId)
                                                   );

                                       if (change.Accepted is DateTimeOffset accepted) entry.Add("accepted", accepted.ToString("o"));
                                       if (change.ReadAt   is DateTimeOffset readAt)   entry.Add("readAt",   readAt.  ToString("o"));

                                       return entry;

                                   })))
                               );

                    // Whether it can be given another tariff at all - which
                    // one, the CSMS says when asked.
                    json.Add("canChange", session.State == WebPaymentState.Charging &&
                                          session.TransactionId is not null         &&
                                          tariff is not null                        &&
                                          !ocpp16                                   &&
                                          connected);

                    charges.Add(json);

                }

            }

            var tariffs = OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault() is OCPIv2_3_0 version
                              ? version.CommonAPI.GetTariffs(PartyId).
                                                  OrderBy(tariff => tariff.Id.ToString(), StringComparer.Ordinal).
                                                  Select (tariff => new JObject(
                                                                        new JProperty("id",           tariff.Id.ToString()),
                                                                        new JProperty("version",      DefaultTariff.IdOf(tariff)),
                                                                        new JProperty("currency",     tariff.Currency.ISOCode),
                                                                        new JProperty("adHoc",        AdHocTariff.IsAdHoc(tariff)),
                                                                        new JProperty("prices",       PricesOf(tariff))
                                                                    )).
                                                  ToArray()
                              : [];

            return new JObject(
                       new JProperty("charges",  charges),
                       new JProperty("tariffs",  new JArray(tariffs))
                   );

        }

        /// <summary>
        /// The prices of a tariff in a few words, element by element: "0.49
        /// EUR/kWh, 1.20 EUR/h; 0.39 EUR/kWh".
        /// </summary>
        private static String PricesOf(V.Tariff Tariff)

            => String.Join("; ", Tariff.TariffElements.Select(element =>
                   String.Join(", ", element.PriceComponents.Select(price => price.Type.ToString() switch {
                       "ENERGY"        => $"{price.Price.ToString(CultureInfo.InvariantCulture)} {Tariff.Currency.ISOCode}/kWh",
                       "TIME"          => $"{price.Price.ToString(CultureInfo.InvariantCulture)} {Tariff.Currency.ISOCode}/h",
                       "PARKING_TIME"  => $"{price.Price.ToString(CultureInfo.InvariantCulture)} {Tariff.Currency.ISOCode}/h parking",
                       "FLAT"          => $"{price.Price.ToString(CultureInfo.InvariantCulture)} {Tariff.Currency.ISOCode} once",
                       var other       => $"{price.Price.ToString(CultureInfo.InvariantCulture)} {Tariff.Currency.ISOCode} {other}"
                   })) + (element.TariffRestrictions is null ? "" : " (restricted)")));

        #endregion

        #region (private) TariffChangedAt(Session, Request)

        /// <summary>
        /// The station says its meter read at the change to a tariff it was
        /// given: from then on the tariff holds. Called under the lock.
        /// </summary>
        private static void TariffChangedAt(WebPaymentSession                     Session,
                                            OCPPv2_1.CS.TransactionEventRequest   Request)
        {

            if (Request.TriggerReason != OCPPv2_1.TriggerReason.TariffChanged ||
                Request.TransactionInfo.TariffId is not OCPPv2_1.Tariff_Id tariffId)
            {
                return;
            }

            var change = Session.TariffChanges.LastOrDefault(candidate => candidate.TariffId == tariffId.ToString() &&
                                                                          candidate.ReadAt is null);

            if (change is not null)
                change.ReadAt = Request.Timestamp;

        }

        #endregion

        #region (private) TariffOf(Session)

        /// <summary>
        /// The tariff of OCPI a charge is under now; null where it was paid for
        /// without one, or it cannot be read.
        /// </summary>
        private static V.Tariff? TariffOf(WebPaymentSession Session)

            => Session.TariffOCPINow is JObject json && V.Tariff.TryParse(json, out var tariff, out _)
                   ? tariff
                   : null;

        #endregion

    }

}
