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

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// What the meter of a charge said at one moment, and whether energy
    /// flowed after it.
    /// </summary>
    /// <param name="At">When.</param>
    /// <param name="EnergyWh">What was charged since the start, in Wh.</param>
    /// <param name="Charging">Whether the car took energy from then on; null where the station did not say.</param>
    public sealed record ChargeSample(DateTimeOffset  At,
                                      Decimal         EnergyWh,
                                      Boolean?        Charging);


    /// <summary>
    /// One line of a settlement: a dimension, priced by one element of the
    /// tariff, how much of it, and what that costs.
    /// </summary>
    /// <param name="Dimension">ENERGY, TIME, PARKING_TIME, FLAT - or MIN_PRICE and MAX_PRICE for what the tariff's least and most added or took away.</param>
    /// <param name="Element">Which element of the tariff priced it, counted from 0; null for MIN_PRICE and MAX_PRICE.</param>
    /// <param name="Unit">kWh, h or session.</param>
    /// <param name="Quantity">How much was billed, step sizes included.</param>
    /// <param name="Used">How much was used, before the step size.</param>
    /// <param name="UnitPrice">The price of one unit, as the tariff says it - gross where its taxes are included.</param>
    /// <param name="VATRate">The VAT in percent, where the tariff names one.</param>
    /// <param name="Net">Without VAT.</param>
    /// <param name="VAT">The VAT.</param>
    /// <param name="Gross">With VAT.</param>
    public sealed record SettlementLine(String    Dimension,
                                        Int32?    Element,
                                        String    Unit,
                                        Decimal   Quantity,
                                        Decimal   Used,
                                        Decimal   UnitPrice,
                                        Decimal?  VATRate,
                                        Decimal   Net,
                                        Decimal   VAT,
                                        Decimal   Gross)
    {

        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("dimension",  Dimension),
                           new JProperty("unit",       Unit),
                           new JProperty("quantity",   Quantity),
                           new JProperty("used",       Used),
                           new JProperty("unitPrice",  UnitPrice),
                           new JProperty("net",        Net),
                           new JProperty("vat",        VAT),
                           new JProperty("gross",      Gross)
                       );

            if (Element is Int32 element)
                json["element"] = element;

            if (VATRate is Decimal rate)
                json["vatRate"] = rate;

            return json;

        }

    }


    /// <summary>
    /// What a charge costs by the tariff it was paid for at, line by line.
    /// </summary>
    /// <param name="Currency">The tariff's currency.</param>
    /// <param name="TaxIncluded">Whether its prices include taxes: yes, no, na.</param>
    /// <param name="Lines">What was billed, in the order it first was.</param>
    /// <param name="Net">The total without VAT.</param>
    /// <param name="VAT">The VAT of it.</param>
    /// <param name="Gross">The total with VAT: what is paid.</param>
    /// <param name="EnergyWh">What was charged, in Wh.</param>
    /// <param name="ChargingTime">How long energy flowed.</param>
    /// <param name="ParkingTime">How long the car stood without.</param>
    public sealed record Settlement(String                         Currency,
                                    String                         TaxIncluded,
                                    IReadOnlyList<SettlementLine>  Lines,
                                    Decimal                        Net,
                                    Decimal                        VAT,
                                    Decimal                        Gross,
                                    Decimal                        EnergyWh,
                                    TimeSpan                       ChargingTime,
                                    TimeSpan                       ParkingTime)
    {

        /// <summary>
        /// The VAT by rate: what of the total was taxed at which rate.
        /// </summary>
        public IEnumerable<(Decimal Rate, Decimal Net, Decimal VAT)> VATByRate

            => Lines.Where  (line => line.VATRate.HasValue).
                     GroupBy(line => line.VATRate!.Value).
                     OrderBy(group => group.Key).
                     Select (group => (group.Key, group.Sum(line => line.Net), group.Sum(line => line.VAT)));

        public JObject ToJSON()

            => new (
                   new JProperty("currency",             Currency),
                   new JProperty("taxIncluded",          TaxIncluded),
                   new JProperty("lines",                new JArray(Lines.Select(line => line.ToJSON()))),
                   new JProperty("net",                  Net),
                   new JProperty("vat",                  VAT),
                   new JProperty("gross",                Gross),
                   new JProperty("vatByRate",            new JArray(VATByRate.Select(rate => new JObject(
                                                             new JProperty("rate",  rate.Rate),
                                                             new JProperty("net",   rate.Net),
                                                             new JProperty("vat",   rate.VAT)
                                                         )))),
                   new JProperty("energyKWh",            Math.Round(EnergyWh / 1000m, 3)),
                   new JProperty("chargingSeconds",      (Int64) Math.Round(ChargingTime.TotalSeconds)),
                   new JProperty("parkingSeconds",       (Int64) Math.Round(ParkingTime. TotalSeconds))
               );

    }


    /// <summary>
    /// Works out what a charge costs by an ad hoc tariff of OCPI 2.3.0, from
    /// what its meter said while it ran.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>As OCPI prices.</b> At every moment of the charge each dimension is
    /// priced by the first element whose restrictions hold then and that has a
    /// price for it: ENERGY for what flows, TIME while the car charges,
    /// PARKING_TIME while it stands without, FLAT once, by the element that
    /// holds at the start. The charge is cut where anything a restriction
    /// looks at changes - the time of day and the day in the location's time
    /// zone, the energy and the duration so far, a meter reading - and each
    /// piece is priced on its own. Between two readings the energy is taken to
    /// have flowed evenly.
    /// </para>
    /// <para>
    /// <b>Step sizes</b> round up the whole of a dimension, by the step size of
    /// the element that priced it last; the rounding is billed at that
    /// element's price. <b>Power</b> restrictions are decided by the mean
    /// power of a piece. <b>Current</b> is not measured here: an element that
    /// holds only for some current is never applied, and neither is one of a
    /// reservation.
    /// </para>
    /// <para>
    /// <b>Money</b> is rounded to the cent line by line, the gross where the
    /// tariff's prices include taxes and the net where they do not; the totals
    /// are the sums of the lines. The tariff's least and most price, where it
    /// has them, are a line of their own.
    /// </para>
    /// </remarks>
    public static class WebPaymentSettlement
    {

        #region Data

        private static readonly TariffDimension[] metered = [
            TariffDimension.ENERGY,
            TariffDimension.TIME,
            TariffDimension.PARKING_TIME
        ];

        #endregion


        #region Settle(Tariff, TimeZone, Start, End, Samples)

        /// <summary>
        /// What a charge from start to end costs by the given tariff.
        /// </summary>
        /// <param name="Tariff">The ad hoc tariff it was paid for at.</param>
        /// <param name="TimeZone">The time zone of its location.</param>
        /// <param name="Start">When it started.</param>
        /// <param name="End">When it ended, or now while it runs.</param>
        /// <param name="Samples">What the meter said, in any order.</param>
        public static Settlement Settle(V.Tariff                     Tariff,
                                        TimeZoneInfo                 TimeZone,
                                        DateTimeOffset               Start,
                                        DateTimeOffset               End,
                                        IEnumerable<ChargeSample>    Samples)
        {

            if (End < Start)
                End = Start;

            var elements  = Tariff.TariffElements.ToArray();
            var timeline  = Timeline(Start, End, Samples);

            // What each piece of the charge is billed as, in the order it came.
            var periods   = new List<(TariffDimension Dimension, Int32 Element, V.PriceComponent Price, Decimal Volume)>();

            var chargingTime  = TimeSpan.Zero;
            var parkingTime   = TimeSpan.Zero;

            var cuts = Cuts(elements, TimeZone, Start, End, timeline);

            for (var i = 0; i + 1 < cuts.Count; i++)
            {

                var from      = cuts[i];
                var to        = cuts[i + 1];
                var length    = to - from;

                if (length <= TimeSpan.Zero)
                    continue;

                var middle    = from + length / 2;
                var energy    = EnergyAt(timeline, to) - EnergyAt(timeline, from);
                var charging  = ChargingAt(timeline, from);
                var kWh       = EnergyAt(timeline, middle) / 1000m;
                var duration  = middle - Start;
                var power_kW  = energy / 1000m / (Decimal) length.TotalHours;

                if (charging) chargingTime += length;
                else          parkingTime  += length;

                foreach (var dimension in metered)
                {

                    var volume = dimension == TariffDimension.ENERGY        ? energy
                               : dimension == TariffDimension.TIME          ? charging  ? (Decimal) length.TotalSeconds : 0m
                               : /* PARKING_TIME */                           !charging ? (Decimal) length.TotalSeconds : 0m;

                    if (volume <= 0)
                        continue;

                    if (PriceOf(elements, dimension, element => Holds(element, TimeZone, middle, kWh, duration, power_kW)) is (Int32 index, V.PriceComponent price))
                        periods.Add((dimension, index, price, volume));

                }

            }

            var lines = new List<SettlementLine>();

            // Once per charge, by what holds at its start.
            if (PriceOf(elements, TariffDimension.FLAT, element => Holds(element, TimeZone, Start, 0m, TimeSpan.Zero, null)) is (Int32 flatElement, V.PriceComponent flat))
                lines.Add(Line(Tariff, "FLAT", flatElement, "session", 1m, 1m, flat));

            foreach (var dimension in metered)
            {

                var ofIt = periods.Where(period => period.Dimension == dimension).ToList();

                if (ofIt.Count == 0)
                    continue;

                // The whole of the dimension, rounded up by the step size of the
                // element that priced it last; the rounding goes to that one.
                var used     = ofIt.Sum(period => period.Volume);
                var step     = Math.Max(1u, ofIt[^1].Price.StepSize);
                var billed   = Math.Ceiling(used / step) * step;
                var extra    = billed - used;

                var groups   = ofIt.
                                   Select ((period, index) => (period, last: index == ofIt.Count - 1)).
                                   GroupBy(entry => (entry.period.Element, entry.period.Price.Price, entry.period.Price.VAT)).
                                   ToList();

                foreach (var group in groups)
                {

                    var volume    = group.Sum(entry => entry.period.Volume);
                    var withStep  = volume + (group.Any(entry => entry.last) ? extra : 0m);
                    var price     = group.First().period.Price;

                    lines.Add(dimension == TariffDimension.ENERGY
                                  ? Line(Tariff, "ENERGY",       group.Key.Element, "kWh", withStep / 1000m,  volume / 1000m,  price)
                                  : Line(Tariff, dimension.ToString(), group.Key.Element, "h", withStep / 3600m, volume / 3600m, price));

                }

            }

            var net    = lines.Sum(line => line.Net);
            var gross  = lines.Sum(line => line.Gross);

            // The least and the most the tariff costs, each a line of its own.
            if (Limit(Tariff.MinPrice, net, gross) is (Decimal minNet, Decimal minGross) && (minGross > 0 || minNet > 0))
                lines.Add(new SettlementLine("MIN_PRICE", null, "session", 1m, 1m, minGross, null, minNet, minGross - minNet, minGross));

            else if (Limit(Tariff.MaxPrice, net, gross) is (Decimal maxNet, Decimal maxGross) && (maxGross < 0 || maxNet < 0))
                lines.Add(new SettlementLine("MAX_PRICE", null, "session", 1m, 1m, maxGross, null, maxNet, maxGross - maxNet, maxGross));

            net    = lines.Sum(line => line.Net);
            gross  = lines.Sum(line => line.Gross);

            return new Settlement(
                       Tariff.Currency.ISOCode,
                       Tariff.TaxIncluded switch {
                           V.TaxIncluded.Yes  => "yes",
                           V.TaxIncluded.No   => "no",
                           _                  => "na"
                       },
                       lines,
                       net,
                       gross - net,
                       gross,
                       EnergyAt(timeline, End),
                       chargingTime,
                       parkingTime
                   );

        }

        #endregion


        #region (private static) Timeline(Start, End, Samples)

        /// <summary>
        /// The readings in order, from nothing at the start, never going back:
        /// a meter that counts less than before has not given anything back.
        /// </summary>
        private static List<ChargeSample> Timeline(DateTimeOffset             Start,
                                                   DateTimeOffset             End,
                                                   IEnumerable<ChargeSample>  Samples)
        {

            var timeline = new List<ChargeSample> { new (Start, 0m, null) };
            var most     = 0m;

            foreach (var sample in Samples.OrderBy(sample => sample.At))
            {

                var at = sample.At < Start ? Start : sample.At > End ? End : sample.At;

                most = Math.Max(most, sample.EnergyWh);

                timeline.Add(new ChargeSample(at, most, sample.Charging));

            }

            return timeline;

        }

        #endregion

        #region (private static) EnergyAt(Timeline, At) / ChargingAt(Timeline, At)

        /// <summary>
        /// What was charged by the given moment, in Wh: evenly between two
        /// readings, as the last one said after them.
        /// </summary>
        private static Decimal EnergyAt(List<ChargeSample>  Timeline,
                                        DateTimeOffset      At)
        {

            for (var i = Timeline.Count - 1; i >= 0; i--)
            {

                var before = Timeline[i];

                if (before.At > At)
                    continue;

                if (i + 1 >= Timeline.Count || Timeline[i + 1].At <= before.At)
                    return before.EnergyWh;

                var after  = Timeline[i + 1];
                var share  = (Decimal) ((At - before.At).TotalSeconds / (after.At - before.At).TotalSeconds);

                return before.EnergyWh + (after.EnergyWh - before.EnergyWh) * share;

            }

            return 0m;

        }

        /// <summary>
        /// Whether the car took energy from the given moment on: as the station
        /// last said; charging where it never did.
        /// </summary>
        private static Boolean ChargingAt(List<ChargeSample>  Timeline,
                                          DateTimeOffset      At)
        {

            for (var i = Timeline.Count - 1; i >= 0; i--)
                if (Timeline[i].At <= At && Timeline[i].Charging is Boolean charging)
                    return charging;

            return true;

        }

        #endregion

        #region (private static) Cuts(Elements, TimeZone, Start, End, Timeline)

        /// <summary>
        /// Where the charge is cut into pieces: wherever anything a restriction
        /// looks at may change, and at every reading.
        /// </summary>
        private static List<DateTimeOffset> Cuts(V.TariffElement[]   Elements,
                                                 TimeZoneInfo        TimeZone,
                                                 DateTimeOffset      Start,
                                                 DateTimeOffset      End,
                                                 List<ChargeSample>  Timeline)
        {

            var cuts = new SortedSet<DateTimeOffset> { Start, End };

            foreach (var sample in Timeline)
                cuts.Add(sample.At);

            // The clock: every local midnight, and every time of day an
            // element starts or ends at, from the day before to the day after.
            var times = Elements.Select (element => element.TariffRestrictions).
                                 Where  (restrictions => restrictions is not null).
                                 SelectMany(restrictions => new[] { restrictions!.StartTime, restrictions.EndTime }).
                                 Where  (time => time.HasValue).
                                 Select (time => new TimeSpan(time!.Value.Hour, time.Value.Minute, 0)).
                                 Append (TimeSpan.Zero).
                                 Distinct().
                                 ToArray();

            var firstDay = TimeZoneInfo.ConvertTime(Start, TimeZone).Date.AddDays(-1);
            var lastDay  = TimeZoneInfo.ConvertTime(End,   TimeZone).Date.AddDays(1);

            for (var day = firstDay; day <= lastDay; day = day.AddDays(1))
                foreach (var time in times)
                {

                    var local = DateTime.SpecifyKind(day + time, DateTimeKind.Unspecified);

                    // A time the clock skips in spring is not a moment.
                    if (TimeZone.IsInvalidTime(local))
                        continue;

                    cuts.Add(new DateTimeOffset(local, TimeZone.GetUtcOffset(local)));

                }

            // The duration and the energy so far.
            foreach (var restrictions in Elements.Select(element => element.TariffRestrictions).OfType<V.TariffRestrictions>())
            {

                if (restrictions.MinDuration is TimeSpan minDuration) cuts.Add(Start + minDuration);
                if (restrictions.MaxDuration is TimeSpan maxDuration) cuts.Add(Start + maxDuration);

                if (restrictions.MinkWh is Decimal minkWh && When(Timeline, minkWh * 1000m) is DateTimeOffset reachedMin) cuts.Add(reachedMin);
                if (restrictions.MaxkWh is Decimal maxkWh && When(Timeline, maxkWh * 1000m) is DateTimeOffset reachedMax) cuts.Add(reachedMax);

            }

            return cuts.Where(cut => cut >= Start && cut <= End).ToList();

        }

        /// <summary>
        /// When the energy charged first reached the given amount, in Wh; null
        /// where it never did.
        /// </summary>
        private static DateTimeOffset? When(List<ChargeSample>  Timeline,
                                            Decimal             EnergyWh)
        {

            if (EnergyWh <= 0)
                return null;

            for (var i = 0; i + 1 < Timeline.Count; i++)
            {

                var before = Timeline[i];
                var after  = Timeline[i + 1];

                if (after.EnergyWh < EnergyWh || after.EnergyWh <= before.EnergyWh)
                    continue;

                var share = (Double) ((EnergyWh - before.EnergyWh) / (after.EnergyWh - before.EnergyWh));

                return before.At + (after.At - before.At) * share;

            }

            return null;

        }

        #endregion

        #region (private static) PriceOf(Elements, Dimension, Holds)

        /// <summary>
        /// The first element that holds and has a price for the dimension, and
        /// that price.
        /// </summary>
        private static (Int32 Element, V.PriceComponent Price)? PriceOf(V.TariffElement[]          Elements,
                                                                        TariffDimension            Dimension,
                                                                        Func<V.TariffElement, Boolean>  Holds)
        {

            for (var i = 0; i < Elements.Length; i++)
            {

                if (!Holds(Elements[i]))
                    continue;

                foreach (var price in Elements[i].PriceComponents)
                    if (price.Type == Dimension)
                        return (i, price);

            }

            return null;

        }

        #endregion

        #region (private static) Holds(Element, TimeZone, At, kWh, Duration, Power_kW)

        /// <summary>
        /// Whether the restrictions of an element hold at a moment of a charge.
        /// </summary>
        /// <param name="Power_kW">The mean power then; null where nothing is known of it.</param>
        private static Boolean Holds(V.TariffElement  Element,
                                     TimeZoneInfo     TimeZone,
                                     DateTimeOffset   At,
                                     Decimal          kWh,
                                     TimeSpan         Duration,
                                     Decimal?         Power_kW)
        {

            if (Element.TariffRestrictions is not V.TariffRestrictions restrictions)
                return true;

            if (restrictions.Reservation is not null)
                return false;

            if (!AdHocTariff.ByTheClock(Element, TimeZone, At))
                return false;

            if (restrictions.MinkWh      is Decimal  minkWh      && kWh      <  minkWh)       return false;
            if (restrictions.MaxkWh      is Decimal  maxkWh      && kWh      >= maxkWh)       return false;
            if (restrictions.MinDuration is TimeSpan minDuration && Duration <  minDuration)  return false;
            if (restrictions.MaxDuration is TimeSpan maxDuration && Duration >= maxDuration)  return false;

            // Not measured here.
            if (restrictions.MinCurrent is not null || restrictions.MaxCurrent is not null)
                return false;

            if (restrictions.MinPower is Decimal minPower && (Power_kW is not Decimal power || power <  minPower)) return false;
            if (restrictions.MaxPower is Decimal maxPower && (Power_kW is not Decimal below || below >= maxPower)) return false;

            return true;

        }

        #endregion

        #region (private static) Line(Tariff, Dimension, Element, Unit, Quantity, Used, Price)

        /// <summary>
        /// A line of the settlement, its money rounded to the cent: the gross
        /// where the tariff's prices include taxes, the net where they do not.
        /// </summary>
        private static SettlementLine Line(V.Tariff          Tariff,
                                           String            Dimension,
                                           Int32             Element,
                                           String            Unit,
                                           Decimal           Quantity,
                                           Decimal           Used,
                                           V.PriceComponent  Price)
        {

            var amount  = Quantity * Price.Price;
            var rate    = Price.VAT;

            Decimal net, gross;

            if (Tariff.TaxIncluded == V.TaxIncluded.Yes)
            {
                gross  = Cents(amount);
                net    = rate is Decimal included ? Cents(gross / (1m + included / 100m)) : gross;
            }
            else
            {
                net    = Cents(amount);
                gross  = Tariff.TaxIncluded == V.TaxIncluded.No && rate is Decimal added
                             ? Cents(net * (1m + added / 100m))
                             : net;
            }

            return new SettlementLine(
                       Dimension,
                       Element,
                       Unit,
                       Math.Round(Quantity, 4, MidpointRounding.AwayFromZero),
                       Math.Round(Used,     4, MidpointRounding.AwayFromZero),
                       Price.Price,
                       Tariff.TaxIncluded == V.TaxIncluded.NA ? null : rate,
                       net,
                       gross - net,
                       gross
                   );

        }

        #endregion

        #region (private static) Limit(Limit, Net, Gross)

        /// <summary>
        /// How far a limit moves the totals: the net and the gross to add,
        /// positive where the charge cost less than the limit, negative where
        /// more. By the gross where the limit names one, by the net otherwise.
        /// </summary>
        private static (Decimal Net, Decimal Gross)? Limit(V.PriceLimit?  Limit,
                                                           Decimal        Net,
                                                           Decimal        Gross)
        {

            if (Limit is not V.PriceLimit limit)
                return null;

            var targetNet    = limit.BeforeTaxes;
            var targetGross  = limit.AfterTaxes ?? (Net > 0 ? Cents(limit.BeforeTaxes * Gross / Net) : limit.BeforeTaxes);

            return (targetNet - Net, targetGross - Gross);

        }

        #endregion

        #region (internal static) Cents(Amount)

        internal static Decimal Cents(Decimal Amount)
            => Math.Round(Amount, 2, MidpointRounding.AwayFromZero);

        #endregion

    }

}
