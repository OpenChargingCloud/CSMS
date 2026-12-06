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

using cloud.charging.open.protocols.OCPI;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// An ad hoc tariff of OCPI 2.3.0 as somebody standing at a charging point
    /// is shown it: what a charge started now costs, from when that changes,
    /// and every element of it with what it depends on.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>"Now" is the start of a charge begun now.</b> OCPI prices each
    /// dimension by the first element whose restrictions hold and that prices
    /// it. Some restrictions are a matter of the clock - time of day, day of
    /// the week, dates - and are decided here, in the time zone of the
    /// location. Others are a matter of the charge - energy so far, duration so
    /// far - and are decided as they stand at its start: nothing charged, no
    /// time gone. A blocking fee after four hours is then no part of "now",
    /// and is in the list of elements, with its condition.
    /// </para>
    /// <para>
    /// Power and current restrictions depend on the car, which nobody knows
    /// before it charges: an element that has them counts as holding, and its
    /// prices are marked conditional. An element of a reservation is none of
    /// an ad hoc charge's.
    /// </para>
    /// <para>
    /// <b>Gross where it can be.</b> A price with taxes included is gross as
    /// it stands; one without is made gross by its VAT, where the tariff names
    /// one, and left without a gross price where it names none - a page
    /// guessing the VAT would be quoting a price nobody set.
    /// </para>
    /// </remarks>
    public static class AdHocTariff
    {

        #region Data

        /// <summary>
        /// How far ahead the next change of price is looked for.
        /// </summary>
        public static readonly TimeSpan  LookAhead   = TimeSpan.FromDays(8);

        /// <summary>
        /// The dimensions, in the order a driver is told them: energy, time,
        /// the session, parking.
        /// </summary>
        private static readonly TariffDimension[]  dimensions = [
            TariffDimension.ENERGY,
            TariffDimension.TIME,
            TariffDimension.FLAT,
            TariffDimension.PARKING_TIME
        ];

        #endregion


        #region IsAdHoc(Tariff)

        /// <summary>
        /// Whether the tariff is one to charge without a contract by: of the
        /// type AD_HOC_PAYMENT, or of none at all.
        /// </summary>
        public static Boolean IsAdHoc(V.Tariff Tariff)

            => !Tariff.TariffType.HasValue ||
                Tariff.TariffType.Value == TariffType.AD_HOC_PAYMENT;

        #endregion

        #region IsValidAt(Tariff, Now)

        /// <summary>
        /// Whether the tariff is in force at the given time: after its start,
        /// before its end, and with something to price.
        /// </summary>
        public static Boolean IsValidAt(V.Tariff        Tariff,
                                        DateTimeOffset  Now)

            => (!Tariff.Start.HasValue || Tariff.Start.Value <= Now) &&
               (!Tariff.End.  HasValue || Tariff.End.  Value >  Now) &&
               Tariff.TariffElements.Any();

        #endregion

        #region ToJSON(Tariff, TimeZone, Now)

        /// <summary>
        /// The tariff as the payment page shows it.
        /// </summary>
        /// <param name="Tariff">An ad hoc tariff in force now.</param>
        /// <param name="TimeZone">The time zone of the location it is charged at.</param>
        /// <param name="Now">Now.</param>
        public static JObject ToJSON(V.Tariff        Tariff,
                                     TimeZoneInfo    TimeZone,
                                     DateTimeOffset  Now)
        {

            var elements    = Tariff.TariffElements.ToArray();
            var atStart     = PricesAtStart(Tariff, elements, TimeZone, Now);
            var nextChange  = NextChange   (Tariff, elements, TimeZone, Now, Signature(atStart));

            return new JObject(

                       new JProperty("id",           Tariff.Id.ToString()),
                       new JProperty("currency",     Tariff.Currency.ISOCode),
                       new JProperty("taxIncluded",  Tariff.TaxIncluded switch {
                                                         V.TaxIncluded.Yes  => "yes",
                                                         V.TaxIncluded.No   => "no",
                                                         _                  => "na"
                                                     }),
                       new JProperty("timeZone",     TimeZone.Id),

                       new JProperty("now",          new JArray(atStart.Select(price => PriceJSON(Tariff, price.Component, price.Conditional)))),
                       new JProperty("nextChange",   nextChange?.ToString("o")),

                       new JProperty("elements",     new JArray(elements.Select(element => new JObject(
                                                         new JProperty("prices",        new JArray(element.PriceComponents.Select(component => PriceJSON(Tariff, component, false)))),
                                                         new JProperty("restrictions",  RestrictionsJSON(element.TariffRestrictions)),
                                                         new JProperty("appliesNow",    ByTheClock(element, TimeZone, Now) && AtTheStart(element))
                                                     )))),

                       new JProperty("minPrice",     PriceLimitJSON(Tariff.MinPrice)),
                       new JProperty("maxPrice",     PriceLimitJSON(Tariff.MaxPrice)),

                       new JProperty("altText",      new JArray(Tariff.TariffAltText.Select(text => new JObject(
                                                         new JProperty("language",  text.Language.ToString()),
                                                         new JProperty("text",      text.Text)
                                                     )))),
                       new JProperty("altURL",       Tariff.TariffAltURL?.ToString()),

                       new JProperty("lastUpdated",  Tariff.LastUpdated.ToString("o"))

                   );

        }

        #endregion


        #region (private static) PricesAtStart(Tariff, Elements, TimeZone, At)

        /// <summary>
        /// For each dimension, the price component of the first element that
        /// holds at the start of a charge begun at the given time.
        /// </summary>
        private static List<(V.PriceComponent Component, Boolean Conditional, Int32 Element)> PricesAtStart(V.Tariff           Tariff,
                                                                                                         V.TariffElement[]  Elements,
                                                                                                         TimeZoneInfo       TimeZone,
                                                                                                         DateTimeOffset     At)
        {

            var prices = new List<(V.PriceComponent, Boolean, Int32)>();

            if (!IsValidAt(Tariff, At))
                return prices;

            foreach (var dimension in dimensions)
            {
                for (var i = 0; i < Elements.Length; i++)
                {

                    var element = Elements[i];

                    if (!ByTheClock(element, TimeZone, At) || !AtTheStart(element))
                        continue;

                    var component = element.PriceComponents.FirstOrDefault(candidate => candidate.Type == dimension);

                    if (component.Type != dimension)
                        continue;

                    prices.Add((component, DependsOnTheCar(element), i));
                    break;

                }
            }

            return prices;

        }

        #endregion

        #region (private static) Signature(Prices)

        /// <summary>
        /// What makes two sets of prices the same set.
        /// </summary>
        private static String Signature(IEnumerable<(V.PriceComponent Component, Boolean Conditional, Int32 Element)> Prices)

            => String.Join("|", Prices.Select(price => $"{price.Element}:{price.Component.Type}:{price.Component.Price}:{price.Component.VAT}:{price.Component.StepSize}"));

        #endregion

        #region (private static) NextChange(Tariff, Elements, TimeZone, Now, Signature)

        /// <summary>
        /// When the prices of a charge begun then are first other than now,
        /// within <see cref="LookAhead"/>; null where they are not.
        /// </summary>
        /// <remarks>
        /// Only at the moments where a restriction of the clock can change -
        /// the start and end times of the elements, midnights, the dates, the
        /// end of the tariff - and not every minute on the way: between two of
        /// those nothing can change.
        /// </remarks>
        private static DateTimeOffset? NextChange(V.Tariff           Tariff,
                                                  V.TariffElement[]  Elements,
                                                  TimeZoneInfo       TimeZone,
                                                  DateTimeOffset     Now,
                                                  String             Signature)
        {

            var candidates  = new SortedSet<DateTimeOffset>();
            var until       = Now + LookAhead;
            var today       = TimeZoneInfo.ConvertTime(Now, TimeZone).Date;

            for (var day = 0; day <= LookAhead.TotalDays; day++)
            {

                var date = today.AddDays(day);

                AddLocal(candidates, date, TimeZone);

                foreach (var restrictions in Elements.Select(element => element.TariffRestrictions).OfType<V.TariffRestrictions>())
                {

                    if (restrictions.StartTime is { } start)
                        AddLocal(candidates, date.AddHours(start.Hour).AddMinutes(start.Minute), TimeZone);

                    if (restrictions.EndTime is { } end)
                        AddLocal(candidates, date.AddHours(end.Hour).AddMinutes(end.Minute), TimeZone);

                }

            }

            foreach (var restrictions in Elements.Select(element => element.TariffRestrictions).OfType<V.TariffRestrictions>())
            {

                if (restrictions.StartDate is { } startDate)
                    AddLocal(candidates, startDate.DateTime.Date, TimeZone);

                if (restrictions.EndDate is { } endDate)
                    AddLocal(candidates, endDate.DateTime.Date, TimeZone);

            }

            if (Tariff.End.HasValue)
                candidates.Add(Tariff.End.Value);

            foreach (var candidate in candidates)
            {

                if (candidate <= Now || candidate > until)
                    continue;

                if (AdHocTariff.Signature(PricesAtStart(Tariff, Elements, TimeZone, candidate)) != Signature)
                    return candidate;

            }

            return null;

        }

        #endregion

        #region (private static) AddLocal(Candidates, Local, TimeZone)

        /// <summary>
        /// A local time of the location as a point in time - none, where the
        /// clocks skip it.
        /// </summary>
        private static void AddLocal(SortedSet<DateTimeOffset>  Candidates,
                                     DateTime                   Local,
                                     TimeZoneInfo               TimeZone)
        {

            var unspecified = DateTime.SpecifyKind(Local, DateTimeKind.Unspecified);

            if (TimeZone.IsInvalidTime(unspecified))
                return;

            Candidates.Add(new DateTimeOffset(unspecified, TimeZone.GetUtcOffset(unspecified)));

        }

        #endregion

        #region (internal static) ByTheClock(Element, TimeZone, At)

        /// <summary>
        /// Whether the restrictions of the clock of an element hold at the
        /// given time, in the time zone of the location: time of day (from its
        /// start, to before its end, across midnight where the end is before
        /// the start), day of the week, dates (from the start date, to before
        /// the end date).
        /// </summary>
        internal static Boolean ByTheClock(V.TariffElement  Element,
                                           TimeZoneInfo     TimeZone,
                                           DateTimeOffset   At)
        {

            if (Element.TariffRestrictions is not V.TariffRestrictions restrictions)
                return true;

            var local   = TimeZoneInfo.ConvertTime(At, TimeZone);
            var minute  = local.Hour * 60 + local.Minute;

            var start   = restrictions.StartTime is { } startTime ? startTime.Hour * 60 + startTime.Minute : (Int32?) null;
            var end     = restrictions.EndTime   is { } endTime   ? endTime.  Hour * 60 + endTime.  Minute : (Int32?) null;

            var byTime  = (start, end) switch {
                              (null,   null)                 => true,
                              (Int32 s, null)                => minute >= s,
                              (null,   Int32 e)              => minute <  e,
                              (Int32 s, Int32 e) when s <= e => minute >= s && minute < e,
                              (Int32 s, Int32 e)             => minute >= s || minute < e
                          };

            if (!byTime)
                return false;

            if (restrictions.DayOfWeek.Any() && !restrictions.DayOfWeek.Contains(local.DayOfWeek))
                return false;

            if (restrictions.StartDate is { } startDate && local.Date <  startDate.DateTime.Date)
                return false;

            if (restrictions.EndDate   is { } endDate   && local.Date >= endDate.  DateTime.Date)
                return false;

            return true;

        }

        #endregion

        #region (private static) AtTheStart(Element)

        /// <summary>
        /// Whether the restrictions of the charge of an element hold at its
        /// start - nothing charged, no time gone, no reservation.
        /// </summary>
        private static Boolean AtTheStart(V.TariffElement Element)
        {

            if (Element.TariffRestrictions is not V.TariffRestrictions restrictions)
                return true;

            return restrictions.Reservation is null                          &&
                   (restrictions.MinkWh      is null || restrictions.MinkWh      <= 0) &&
                   (restrictions.MaxkWh      is null || restrictions.MaxkWh      >  0) &&
                   (restrictions.MinDuration is null || restrictions.MinDuration <= TimeSpan.Zero) &&
                   (restrictions.MaxDuration is null || restrictions.MaxDuration >  TimeSpan.Zero);

        }

        #endregion

        #region (private static) DependsOnTheCar(Element)

        /// <summary>
        /// Whether an element holds only for some power or current - which
        /// depends on the car.
        /// </summary>
        private static Boolean DependsOnTheCar(V.TariffElement Element)

            => Element.TariffRestrictions is V.TariffRestrictions restrictions &&
               (restrictions.MinPower   is not null || restrictions.MaxPower   is not null ||
                restrictions.MinCurrent is not null || restrictions.MaxCurrent is not null);

        #endregion

        #region (private static) PriceJSON(Tariff, Component, Conditional)

        /// <summary>
        /// One price, in its unit, and gross where that can be said.
        /// </summary>
        private static JObject PriceJSON(V.Tariff          Tariff,
                                         V.PriceComponent  Component,
                                         Boolean           Conditional)
        {

            Decimal? gross = Tariff.TaxIncluded switch {
                                 V.TaxIncluded.Yes  => Component.Price,
                                 V.TaxIncluded.NA   => Component.Price,
                                 _                  => Component.VAT is Decimal vat
                                                           ? Math.Round(Component.Price * (1 + vat / 100m), 4)
                                                           : null
                             };

            return new JObject(
                       new JProperty("dimension",    Component.Type.ToString()),
                       new JProperty("unit",         Component.Type == TariffDimension.ENERGY ? "kWh"
                                                   : Component.Type == TariffDimension.FLAT   ? "session"
                                                   :                                             "h"),
                       new JProperty("price",        Component.Price),
                       new JProperty("vat",          Component.VAT),
                       new JProperty("gross",        gross),
                       new JProperty("stepSize",     Component.StepSize),
                       new JProperty("conditional",  Conditional)
                   );

        }

        #endregion

        #region (private static) RestrictionsJSON(Restrictions)

        /// <summary>
        /// What an element depends on, as the page words it; null for nothing.
        /// </summary>
        private static JObject? RestrictionsJSON(V.TariffRestrictions? Restrictions)
        {

            if (Restrictions is not V.TariffRestrictions restrictions)
                return null;

            var json = new JObject();

            if (restrictions.StartTime   is { } startTime)  json.Add("startTime",           $"{startTime.Hour:00}:{startTime.Minute:00}");
            if (restrictions.EndTime     is { } endTime)    json.Add("endTime",             $"{endTime.  Hour:00}:{endTime.  Minute:00}");
            if (restrictions.StartDate   is { } startDate)  json.Add("startDate",           startDate.DateTime.ToString("yyyy-MM-dd"));
            if (restrictions.EndDate     is { } endDate)    json.Add("endDate",             endDate.  DateTime.ToString("yyyy-MM-dd"));
            if (restrictions.DayOfWeek.Any())               json.Add("daysOfWeek",          new JArray(restrictions.DayOfWeek.Select(day => day.ToString().ToUpperInvariant())));
            if (restrictions.MinkWh      is { } minKWh)     json.Add("minKWh",              minKWh);
            if (restrictions.MaxkWh      is { } maxKWh)     json.Add("maxKWh",              maxKWh);
            if (restrictions.MinPower    is { } minPower)   json.Add("minPowerKW",          minPower);
            if (restrictions.MaxPower    is { } maxPower)   json.Add("maxPowerKW",          maxPower);
            if (restrictions.MinCurrent  is { } minCurrent) json.Add("minCurrentA",         minCurrent);
            if (restrictions.MaxCurrent  is { } maxCurrent) json.Add("maxCurrentA",         maxCurrent);
            if (restrictions.MinDuration is { } minTime)    json.Add("minDurationMinutes",  Math.Round(minTime.TotalMinutes, 2));
            if (restrictions.MaxDuration is { } maxTime)    json.Add("maxDurationMinutes",  Math.Round(maxTime.TotalMinutes, 2));
            if (restrictions.Reservation is not null)       json.Add("reservation",         true);

            return json.Count > 0 ? json : null;

        }

        #endregion

        #region (private static) PriceLimitJSON(Limit)

        private static JObject? PriceLimitJSON(V.PriceLimit? Limit)

            => Limit is V.PriceLimit limit
                   ? new JObject(
                         new JProperty("exclVat",  limit.BeforeTaxes),
                         new JProperty("inclVat",  limit.AfterTaxes)
                     )
                   : null;

        #endregion

    }

}
