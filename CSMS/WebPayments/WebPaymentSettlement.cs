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
    /// <param name="Signed">Whether the meter signed it: a reading of the OCMF document of the charge that verified.</param>
    /// <param name="AtAChange">Whether the meter signed it as its reading at a change of the tariff: OCMF "T".</param>
    public sealed record ChargeSample(DateTimeOffset  At,
                                      Decimal         EnergyWh,
                                      Boolean?        Charging,
                                      Boolean         Signed     = false,
                                      Boolean         AtAChange  = false);


    /// <summary>
    /// A part of a charge the price changed in without a signed reading of the
    /// meter at the change: what is billed of it, at the lowest of the prices
    /// that held in it - a billing error, said on the settlement.
    /// </summary>
    /// <param name="From">The reading before the change: the start, or a signed one.</param>
    /// <param name="To">The reading after it: a signed one, or the end.</param>
    /// <param name="Dimension">ENERGY, TIME or PARKING_TIME.</param>
    /// <param name="Unit">kWh or h.</param>
    /// <param name="Quantity">How much of the dimension it was.</param>
    /// <param name="Prices">The prices of one unit that held in it, lowest first; 0 where one held that has no price for it.</param>
    /// <param name="Billed">The price it was billed at: the lowest.</param>
    public sealed record BillingError(DateTimeOffset          From,
                                      DateTimeOffset          To,
                                      String                  Dimension,
                                      String                  Unit,
                                      Decimal                 Quantity,
                                      IReadOnlyList<Decimal>  Prices,
                                      Decimal                 Billed)
    {

        public JObject ToJSON()

            => new (
                   new JProperty("from",       From.ToString("o")),
                   new JProperty("to",         To.  ToString("o")),
                   new JProperty("dimension",  Dimension),
                   new JProperty("unit",       Unit),
                   new JProperty("quantity",   Math.Round(Quantity, 4, MidpointRounding.AwayFromZero)),
                   new JProperty("prices",     new JArray(Prices)),
                   new JProperty("billed",     Billed)
               );

    }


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
    /// <param name="Tariff">Which of the tariffs of the charge priced it, counted from 0: only where it had more than one (see <see cref="Settlement.Tariffs"/>).</param>
    public sealed record SettlementLine(String    Dimension,
                                        Int32?    Element,
                                        String    Unit,
                                        Decimal   Quantity,
                                        Decimal   Used,
                                        Decimal   UnitPrice,
                                        Decimal?  VATRate,
                                        Decimal   Net,
                                        Decimal   VAT,
                                        Decimal   Gross,
                                        Int32?    Tariff  = null)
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

            if (Tariff is Int32 tariff)
                json["tariff"] = tariff;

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
    /// <param name="BillingErrors">Where the price changed without a signed reading at the change, and what was billed instead.</param>
    /// <param name="Tariffs">Where the charge was given another tariff while it ran: each tariff, from when it held - the first from the start. Empty where it had one.</param>
    public sealed record Settlement(String                         Currency,
                                    String                         TaxIncluded,
                                    IReadOnlyList<SettlementLine>  Lines,
                                    Decimal                        Net,
                                    Decimal                        VAT,
                                    Decimal                        Gross,
                                    Decimal                        EnergyWh,
                                    TimeSpan                       ChargingTime,
                                    TimeSpan                       ParkingTime,
                                    IReadOnlyList<BillingError>    BillingErrors,
                                    IReadOnlyList<SettledTariff>?  Tariffs  = null)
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
        {

            var json = new JObject(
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
                   new JProperty("parkingSeconds",       (Int64) Math.Round(ParkingTime. TotalSeconds)),
                   new JProperty("billingErrors",        new JArray(BillingErrors.Select(error => error.ToJSON())))
               );

            if (Tariffs is { Count: > 0 } tariffs)
                json.Add("tariffs", new JArray(tariffs.Select(tariff => tariff.ToJSON())));

            return json;

        }

    }


    /// <summary>
    /// One of the tariffs a charge was settled by, where it had more than one:
    /// the CSMS gave it another while it ran (ChangeTransactionTariff).
    /// </summary>
    /// <param name="From">From when it held: the start, or the signed reading at the change - or the change itself, where the meter signed none at it.</param>
    /// <param name="Id">The tariff, as the station was given it: its id of OCPI and when it was last updated.</param>
    /// <param name="EnergyWh">The energy charged while it held, in Wh: between the readings at its change and at the next - what a charging period of OCPI says.</param>
    /// <param name="Duration">How long it held: up to the next change, or to the end.</param>
    public sealed record SettledTariff(DateTimeOffset  From,
                                       String          Id,
                                       Decimal         EnergyWh  = 0,
                                       TimeSpan        Duration  = default)
    {

        public JObject ToJSON()

            => new (
                   new JProperty("from",      From.ToString("o")),
                   new JProperty("id",        Id),
                   new JProperty("energyWh",  EnergyWh)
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
    /// holds at the start.
    /// </para>
    /// <para>
    /// <b>Measured, never worked out.</b> What flowed is known at the readings
    /// the meter signed and at the start and the end - and nowhere between
    /// them: the energy is never spread over the time between two readings.
    /// Where a charge has a signed document, only what was signed counts;
    /// readings that were not signed say whether the car charged, and nothing
    /// of how much. The price of a part between two such readings is known
    /// where it is the same all through it, and where it changes only with
    /// the energy so far - a price of the first 10 kWh - which cuts the energy
    /// itself. Where it changes with the clock, the duration or anything else
    /// in between, the meter should have signed a reading at the change (OCMF
    /// "T"). Where it did not, the part is billed at the lowest of the prices
    /// that held in it, and that is a billing error the settlement says (see
    /// <see cref="BillingError"/>). The reading at a change is one the meter
    /// signed as its reading at a change (OCMF "T") where there is one within
    /// <see cref="AtTheChange"/> of it, else any it signed: the first at it or
    /// within that after it - a meter reads at the change or a moment after,
    /// and a station says when to the second only -, else the last within
    /// that before it. The start of the charge is no reading at a change.
    /// </para>
    /// <para>
    /// <b>Step sizes</b> round up the whole of a dimension, by the step size of
    /// the element that priced it last; the rounding is billed at that
    /// element's price. <b>Power</b> restrictions are decided by the mean
    /// power between two readings. <b>Current</b> is not measured here: an element that
    /// holds only for some current is never applied, and neither is one of a
    /// reservation.
    /// </para>
    /// <para>
    /// <b>Money</b> is rounded to the cent line by line, the gross where the
    /// tariff's prices include taxes and the net where they do not; the totals
    /// are the sums of the lines. The tariff's least and most price, where it
    /// has them, are a line of their own.
    /// </para>
    /// <para>
    /// <b>Another tariff while it runs.</b> Where the CSMS gave the charge
    /// another tariff (ChangeTransactionTariff), each tariff prices the time
    /// from its change on - which is a change of the price like any other: the
    /// meter signed a reading at it (OCMF "T"), and the tariff holds from that
    /// reading, or the part around it is billed at the lowest price that held
    /// in it, a billing error. FLAT is priced once, by the tariff of the
    /// start. Of the least prices, the lowest holds, and only where every
    /// tariff has one; of the most prices, the lowest of those there are -
    /// whichever way, nothing the charge was sold with costs more. The
    /// tariffs share a currency, and whether their prices include taxes.
    /// </para>
    /// </remarks>
    public static class WebPaymentSettlement
    {

        #region Data

        /// <summary>
        /// How far from a change of the price a signed reading may be and still
        /// be the reading at it: a meter told to read at the change reads a
        /// moment after it, and a station that says when its meter read says
        /// it to the second, so a moment before it.
        /// </summary>
        public static readonly TimeSpan AtTheChange = TimeSpan.FromSeconds(2);

        private static readonly TariffDimension[] metered = [
            TariffDimension.ENERGY,
            TariffDimension.TIME,
            TariffDimension.PARKING_TIME
        ];

        #endregion


        #region Settle(Tariff,  TimeZone, Start, End, Samples)

        /// <summary>
        /// What a charge from start to end costs by the given tariff.
        /// </summary>
        /// <param name="Tariff">The ad hoc tariff it was paid for at.</param>
        /// <param name="TimeZone">The time zone of its location.</param>
        /// <param name="Start">When it started.</param>
        /// <param name="End">When it ended, or now while it runs.</param>
        /// <param name="Samples">What the meter said, in any order - signed or not.</param>
        public static Settlement Settle(V.Tariff                     Tariff,
                                        TimeZoneInfo                 TimeZone,
                                        DateTimeOffset               Start,
                                        DateTimeOffset               End,
                                        IEnumerable<ChargeSample>    Samples)

            => Settle([ (Start, Tariff) ], TimeZone, Start, End, Samples);

        #endregion

        #region Settle(Tariffs, TimeZone, Start, End, Samples)

        /// <summary>
        /// What a charge from start to end costs by the tariffs it was given,
        /// each from its change on.
        /// </summary>
        /// <param name="Tariffs">The ad hoc tariff it was paid for at, and each it was given while it ran, from when the CSMS says it was given it: the first holds from the start, whatever it says.</param>
        /// <param name="TimeZone">The time zone of its location.</param>
        /// <param name="Start">When it started.</param>
        /// <param name="End">When it ended, or now while it runs.</param>
        /// <param name="Samples">What the meter said, in any order - signed or not.</param>
        public static Settlement Settle(IReadOnlyList<(DateTimeOffset From, V.Tariff Tariff)>  Tariffs,
                                        TimeZoneInfo                                          TimeZone,
                                        DateTimeOffset                                        Start,
                                        DateTimeOffset                                        End,
                                        IEnumerable<ChargeSample>                             Samples)
        {

            if (Tariffs.Count == 0)
                throw new ArgumentException("A charge is settled by at least one tariff.", nameof(Tariffs));

            if (End < Start)
                End = Start;

            var samples   = Samples.ToArray();
            var readings  = Readings(Start, End, samples);
            var states    = samples.Where (sample => sample.Charging.HasValue).
                                    Select(sample => (At: Clamp(sample.At, Start, End), Charging: sample.Charging!.Value)).
                                    OrderBy(state => state.At).
                                    ToArray();

            // The tariffs in the order they held, each from the signed reading
            // at its change, where the meter signed one there - never from the
            // start, which is the first of the readings and no reading of the
            // meter's at a change.
            // The first is the one it was paid for at, and holds from the
            // start, even where a change is said to have been read a moment
            // before it - to the second.
            var signedAt  = readings.Skip(1).Where(reading => reading.Signed).ToArray();
            var ordered   = Tariffs.Take(1).Concat(Tariffs.Skip(1).OrderBy(tariff => tariff.From)).ToArray();
            var tariffs   = ordered.Select(tariff => tariff.Tariff).ToArray();
            var from      = ordered.Select((tariff, index) => index == 0
                                                                  ? Start
                                                                  : AtASignedReading(Clamp(tariff.From, Start, End), signedAt)).
                                    ToArray();
            var elementsOf = tariffs.Select(tariff => tariff.TariffElements.ToArray()).ToArray();
            var elements  = elementsOf.SelectMany(ofOne => ofOne).ToArray();

            // What each part of the charge is billed as, in the order it came.
            var periods       = new List<(TariffDimension Dimension, Int32 Tariff, Int32 Element, V.PriceComponent Price, Decimal Volume)>();
            var errors        = new List<BillingError>();

            var chargingTime  = TimeSpan.Zero;
            var parkingTime   = TimeSpan.Zero;

            var cuts          = Cuts(elements, TimeZone, Start, End, readings, states, from.Skip(1));

            // The energy so far at which a price may change: the energy itself
            // is cut there, which needs no reading.
            var thresholds    = elements.Select (element => element.TariffRestrictions).
                                         OfType<V.TariffRestrictions>().
                                         SelectMany(restrictions => new[] { restrictions.MinkWh, restrictions.MaxkWh }).
                                         OfType<Decimal>().
                                         Select (kWh => kWh * 1000m).
                                         Distinct().
                                         Order().
                                         ToArray();

            for (var r = 0; r + 1 < readings.Count; r++)
            {

                var before    = readings[r];
                var after     = readings[r + 1];
                var length    = after.At - before.At;
                var energy    = after.EnergyWh - before.EnergyWh;

                if (length <= TimeSpan.Zero && energy <= 0)
                    continue;

                // The mean power between the two readings: what was measured.
                Decimal? power_kW = length > TimeSpan.Zero ? energy / 1000m / (Decimal) length.TotalHours : null;

                // The energy between them, cut where a price of the energy so
                // far may change: from, to, and the energy so far within it.
                var bands     = Bands(before.EnergyWh, after.EnergyWh, thresholds);

                // The parts between them, cut by the clock, the duration and
                // whether the car charges.
                var edges     = cuts.Where  (cut => cut > before.At && cut < after.At).
                                     Prepend(before.At).
                                     Append (after.At).
                                     ToArray();

                var parts     = edges.Zip(edges.Skip(1)).ToArray();

                #region The energy

                if (energy > 0)
                {

                    // The price of each band, in each part: where it is the same
                    // in every part, the bands are billed as they are.
                    var priced = parts.Select(part => bands.Select(band => PriceAt(Middle(part), TariffDimension.ENERGY,
                                                                                      element => Holds(element, TimeZone, Middle(part), band.kWh / 1000m, Middle(part) - Start, power_kW))).
                                                            ToArray()).
                                       ToArray();

                    if (priced.All(inPart => inPart.SequenceEqual(priced[0])))
                    {
                        for (var b = 0; b < bands.Length; b++)
                            if (priced[0][b] is (Int32 tariff, Int32 element, V.PriceComponent price))
                                periods.Add((TariffDimension.ENERGY, tariff, element, price, bands[b].Wh));
                    }

                    else
                        Lowest(TariffDimension.ENERGY, "kWh", before.At, after.At, energy, energy / 1000m, priced.SelectMany(inPart => inPart));

                }

                #endregion

                #region The time

                foreach (var part in parts.Where(part => part.Second > part.First))
                {

                    var charging   = ChargingAt(states, part.First);
                    var seconds    = (Decimal) (part.Second - part.First).TotalSeconds;
                    var dimension  = charging ? TariffDimension.TIME : TariffDimension.PARKING_TIME;

                    if (charging) chargingTime += part.Second - part.First;
                    else          parkingTime  += part.Second - part.First;

                    var priced     = bands.Select(band => PriceAt(Middle(part), dimension,
                                                                    element => Holds(element, TimeZone, Middle(part), band.kWh / 1000m, Middle(part) - Start, power_kW))).
                                           Distinct().
                                           ToArray();

                    if (priced.Length == 1)
                    {
                        if (priced[0] is (Int32 tariff, Int32 element, V.PriceComponent price))
                            periods.Add((dimension, tariff, element, price, seconds));
                    }

                    // Whether a price of the energy so far held, while the energy
                    // between the readings is not known: not measured.
                    else
                        Lowest(dimension, "h", before.At, after.At, seconds, seconds / 3600m, priced);

                }

                #endregion

            }

            var lines = new List<SettlementLine>();

            // Which tariff a line is of, where there was more than one.
            Int32? Which(Int32 Tariff) => tariffs.Length > 1 ? Tariff : null;

            // Once per charge, by what holds at its start.
            if (PriceAt(Start, TariffDimension.FLAT, element => Holds(element, TimeZone, Start, 0m, TimeSpan.Zero, null)) is (Int32 flatTariff, Int32 flatElement, V.PriceComponent flat))
                lines.Add(Line(tariffs[flatTariff], "FLAT", flatElement, "session", 1m, 1m, flat) with { Tariff = Which(flatTariff) });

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
                                   GroupBy(entry => (entry.period.Tariff, entry.period.Element, entry.period.Price.Price, entry.period.Price.VAT)).
                                   ToList();

                foreach (var group in groups)
                {

                    var volume    = group.Sum(entry => entry.period.Volume);
                    var withStep  = volume + (group.Any(entry => entry.last) ? extra : 0m);
                    var price     = group.First().period.Price;
                    var tariff    = tariffs[group.Key.Tariff];

                    lines.Add((dimension == TariffDimension.ENERGY
                                   ? Line(tariff, "ENERGY",             group.Key.Element, "kWh", withStep / 1000m, volume / 1000m, price)
                                   : Line(tariff, dimension.ToString(), group.Key.Element, "h",   withStep / 3600m, volume / 3600m, price))
                              with { Tariff = Which(group.Key.Tariff) });

                }

            }

            var net    = lines.Sum(line => line.Net);
            var gross  = lines.Sum(line => line.Gross);

            // The least and the most the tariffs cost, each a line of its own:
            // of the least, the lowest, where every tariff has one; of the
            // most, the lowest there is.
            V.PriceLimit? minPrice = tariffs.All(tariff => tariff.MinPrice.HasValue)
                                         ? tariffs.Select(tariff => tariff.MinPrice!.Value).MinBy(limit => limit.BeforeTaxes)
                                         : null;

            V.PriceLimit? maxPrice = tariffs.Any(tariff => tariff.MaxPrice.HasValue)
                                         ? tariffs.Where(tariff => tariff.MaxPrice.HasValue).Select(tariff => tariff.MaxPrice!.Value).MinBy(limit => limit.BeforeTaxes)
                                         : null;

            if (Limit(minPrice, net, gross) is (Decimal minNet, Decimal minGross) && (minGross > 0 || minNet > 0))
                lines.Add(new SettlementLine("MIN_PRICE", null, "session", 1m, 1m, minGross, null, minNet, minGross - minNet, minGross));

            else if (Limit(maxPrice, net, gross) is (Decimal maxNet, Decimal maxGross) && (maxGross < 0 || maxNet < 0))
                lines.Add(new SettlementLine("MAX_PRICE", null, "session", 1m, 1m, maxGross, null, maxNet, maxGross - maxNet, maxGross));

            net    = lines.Sum(line => line.Net);
            gross  = lines.Sum(line => line.Gross);

            return new Settlement(
                       tariffs[0].Currency.ISOCode,
                       tariffs[0].TaxIncluded switch {
                           V.TaxIncluded.Yes  => "yes",
                           V.TaxIncluded.No   => "no",
                           _                  => "na"
                       },
                       lines,
                       net,
                       gross - net,
                       gross,
                       readings[^1].EnergyWh,
                       chargingTime,
                       parkingTime,
                       // One for each stretch between two readings, dimension and price.
                       errors.GroupBy(error => (error.From, error.To, error.Dimension, error.Billed)).
                              Select (group => group.First() with {
                                                   Quantity  = group.Sum(error => error.Quantity),
                                                   Prices    = group.SelectMany(error => error.Prices).Distinct().Order().ToArray()
                                               }).
                              ToArray(),
                       tariffs.Length > 1
                           ? tariffs.Select((tariff, index) => {
                                         var until = index + 1 < from.Length ? from[index + 1] : End;
                                         return new SettledTariff(from[index],
                                                                  DefaultTariff.IdOf(tariff),
                                                                  Math.Max(0, EnergyAt(until) - EnergyAt(from[index])),
                                                                  until > from[index] ? until - from[index] : TimeSpan.Zero);
                                     }).ToArray()
                           : []
                   );


            // The energy so far at a moment: that of the last reading at it or
            // before it - at a change, the signed reading it is cut at.
            Decimal EnergyAt(DateTimeOffset At)
                => readings.LastOrDefault(reading => reading.At <= At)?.EnergyWh ?? 0;


            // The tariff that holds at a moment, and its price of the
            // dimension there.
            (Int32 Tariff, Int32 Element, V.PriceComponent Price)? PriceAt(DateTimeOffset                  At,
                                                                           TariffDimension                 Dimension,
                                                                           Func<V.TariffElement, Boolean>  Holds)
            {

                var tariff = 0;

                for (var t = 1; t < from.Length; t++)
                    if (from[t] <= At)
                        tariff = t;

                return PriceOf(elementsOf[tariff], Dimension, Holds) is (Int32 element, V.PriceComponent price)
                           ? (tariff, element, price)
                           : null;

            }


            // A part the price changed in without a signed reading at the
            // change: billed at the lowest price that held in it - nothing,
            // where one held that has no price for it - and said.
            void Lowest(TariffDimension                                                    Dimension,
                        String                                                             Unit,
                        DateTimeOffset                                                     From,
                        DateTimeOffset                                                     To,
                        Decimal                                                            Volume,
                        Decimal                                                            Quantity,
                        IEnumerable<(Int32 Tariff, Int32 Element, V.PriceComponent Price)?> Prices)
            {

                var held    = Prices.Distinct().ToArray();
                var lowest  = held.OfType<(Int32 Tariff, Int32 Element, V.PriceComponent Price)>().
                                   OrderBy(price => price.Price.Price).
                                   FirstOrDefault();

                var free    = held.Any(price => price is null) || lowest == default;

                if (!free)
                    periods.Add((Dimension, lowest.Tariff, lowest.Element, lowest.Price, Volume));

                errors.Add(new BillingError(
                               From,
                               To,
                               Dimension.ToString(),
                               Unit,
                               Quantity,
                               held.Select(price => price?.Price.Price ?? 0m).Distinct().Order().ToArray(),
                               free ? 0m : lowest.Price.Price
                           ));

            }

        }

        #endregion


        #region (private static) Readings(Start, End, Samples)

        /// <summary>
        /// Where what flowed is known: the start, every reading the meter
        /// signed, and the end - with what was charged by then, never going
        /// back. Where the charge has signed readings, the energy is theirs;
        /// where it has none, the end is the most any reading said.
        /// </summary>
        private static List<ChargeSample> Readings(DateTimeOffset  Start,
                                                   DateTimeOffset  End,
                                                   ChargeSample[]  Samples)
        {

            var signed    = Samples.Where(sample => sample.Signed).OrderBy(sample => sample.At).ToArray();
            var readings  = new List<ChargeSample> { new (Start, 0m, null, true) };
            var most      = 0m;

            foreach (var sample in signed)
            {

                most = Math.Max(most, sample.EnergyWh);

                var at = Clamp(sample.At, Start, End);

                // Two readings at one moment: the later one says what it was -
                // but the start is nothing charged, whatever a meter whose clock
                // is behind says at it.
                if (readings.Count > 1 && readings[^1].At == at)
                    readings[^1] = new ChargeSample(at, most, null, true, readings[^1].AtAChange || sample.AtAChange);
                else
                    readings.Add(new ChargeSample(at, most, null, true, sample.AtAChange));

            }

            if (signed.Length == 0)
                most = Samples.Select(sample => sample.EnergyWh).DefaultIfEmpty(0m).Max();

            if (readings[^1].At < End)
                readings.Add(new ChargeSample(End, most, null, signed.Length > 0));
            else
                readings[^1] = new ChargeSample(End, most, null, readings[^1].Signed, readings[^1].AtAChange);

            return readings;

        }

        #endregion

        #region (private static) Bands(From, To, Thresholds)

        /// <summary>
        /// The energy between two readings, cut where a price of the energy so
        /// far may change: how much of it is in each band, and the energy so far
        /// in the middle of it.
        /// </summary>
        private static (Decimal Wh, Decimal kWh)[] Bands(Decimal    From,
                                                         Decimal    To,
                                                         Decimal[]  Thresholds)
        {

            if (To <= From)
                return [ (0m, From) ];

            var edges = Thresholds.Where(threshold => threshold > From && threshold < To).
                                   Prepend(From).
                                   Append (To).
                                   ToArray();

            return edges.Zip(edges.Skip(1)).
                         Select(band => (band.Second - band.First, (band.First + band.Second) / 2m)).
                         ToArray();

        }

        #endregion

        #region (private static) ChargingAt(States, At) / Middle(Part) / Clamp(At, Start, End)

        /// <summary>
        /// Whether the car took energy from the given moment on: as the station
        /// last said; charging where it never did.
        /// </summary>
        private static Boolean ChargingAt((DateTimeOffset At, Boolean Charging)[]  States,
                                          DateTimeOffset                           At)
        {

            for (var i = States.Length - 1; i >= 0; i--)
                if (States[i].At <= At)
                    return States[i].Charging;

            return true;

        }

        private static DateTimeOffset Middle((DateTimeOffset First, DateTimeOffset Second) Part)
            => Part.First + (Part.Second - Part.First) / 2;

        private static DateTimeOffset Clamp(DateTimeOffset At, DateTimeOffset Start, DateTimeOffset End)
            => At < Start ? Start : At > End ? End : At;

        #endregion

        #region (private static) Cuts(Elements, TimeZone, Start, End, Readings, States, TariffChanges)

        /// <summary>
        /// Where the time of a charge is cut: wherever the clock, the duration
        /// or whether the car charges may change a price, at every reading, and
        /// where the charge was given another tariff. A change within
        /// <see cref="AtTheChange"/> of a signed reading is taken to be at that
        /// reading.
        /// </summary>
        /// <param name="TariffChanges">Where it was given another tariff: already at the signed reading at it, where there is one.</param>
        private static List<DateTimeOffset> Cuts(V.TariffElement[]                        Elements,
                                                 TimeZoneInfo                             TimeZone,
                                                 DateTimeOffset                           Start,
                                                 DateTimeOffset                           End,
                                                 List<ChargeSample>                       Readings,
                                                 (DateTimeOffset At, Boolean Charging)[]  States,
                                                 IEnumerable<DateTimeOffset>              TariffChanges)
        {

            var changes = new List<DateTimeOffset>();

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

                    changes.Add(new DateTimeOffset(local, TimeZone.GetUtcOffset(local)));

                }

            // The duration so far.
            foreach (var restrictions in Elements.Select(element => element.TariffRestrictions).OfType<V.TariffRestrictions>())
            {
                if (restrictions.MinDuration is TimeSpan minDuration) changes.Add(Start + minDuration);
                if (restrictions.MaxDuration is TimeSpan maxDuration) changes.Add(Start + maxDuration);
            }

            // A change right at a signed reading is at that reading - the start
            // is none.
            var signed = Readings.Skip(1).Where(reading => reading.Signed).ToArray();

            var cuts   = new SortedSet<DateTimeOffset> { Start, End };

            foreach (var reading in Readings)
                cuts.Add(reading.At);

            foreach (var state in States)
                cuts.Add(state.At);

            foreach (var change in changes)
                cuts.Add(AtASignedReading(change, signed));

            foreach (var change in TariffChanges)
                cuts.Add(change);

            return cuts.Where(cut => cut >= Start && cut <= End).ToList();

        }

        #endregion

        #region (private static) AtASignedReading(Change, Signed)

        /// <summary>
        /// A change of the price: at the reading the meter signed at a change
        /// (OCMF "T") within <see cref="AtTheChange"/> of it, where there is
        /// one, else at another signed reading within that, else where it is.
        /// Not the nearest: the moment a station says its meter read is to the
        /// second, so it may lie before the reading - and the start's or the
        /// end's reading may be nearer to it than the one at the change.
        /// </summary>
        private static DateTimeOffset AtASignedReading(DateTimeOffset  Change,
                                                       ChargeSample[]  Signed)

            => Near(Change, Signed.Where(reading => reading.AtAChange)) ??
               Near(Change, Signed) ??
               Change;

        /// <summary>
        /// Of the given readings, the first at the change or within
        /// <see cref="AtTheChange"/> after it - the meter reads at the change or
        /// a moment after -, else the last within that before it.
        /// </summary>
        private static DateTimeOffset? Near(DateTimeOffset             Change,
                                            IEnumerable<ChargeSample>  Readings)
        {

            var at = Readings.Select(reading => reading.At).ToArray();

            return at.Where (reading => reading >= Change && reading - Change <= AtTheChange).
                      Select(reading => (DateTimeOffset?) reading).
                      Min()
                ?? at.Where (reading => reading <  Change && Change - reading <= AtTheChange).
                      Select(reading => (DateTimeOffset?) reading).
                      Max();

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
