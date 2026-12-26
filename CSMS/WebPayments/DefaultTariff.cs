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

using System.Text;
using System.Security.Cryptography;

using Newtonsoft.Json;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;

using cloud.charging.open.protocols.OCPI;

using V        = cloud.charging.open.protocols.OCPIv2_3_0;
using OCPPv1_6 = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv2_1 = cloud.charging.open.protocols.OCPPv2_1;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// An ad hoc tariff of OCPI 2.3.0 as the tariff of OCPP 2.1 a station is
    /// given with SetDefaultTariff: the display shows the price the payment
    /// page shows.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>One dimension, one list.</b> OCPI prices each dimension by the first
    /// element whose restrictions hold; OCPP 2.1 by the first price of a
    /// dimension whose conditions hold. The prices of the elements go to
    /// their dimensions in the order of the elements, each with the
    /// restrictions of its element as its conditions: ENERGY to energy, TIME
    /// to the charging time (per minute: OCPI prices it per hour), PARKING_TIME
    /// to the idle time, FLAT to the fixed fee.
    /// </para>
    /// <para>
    /// <b>Net, with the VAT beside it.</b> The prices of OCPP 2.1 are without
    /// taxes. A price of OCPI with taxes included is made net by its VAT; the
    /// VAT goes with the dimension as a tax rate. A price with taxes included
    /// and no VAT named cannot be made net: it is given as it is, without a tax
    /// rate. Where no taxes apply (OCPI "N/A"), there are none.
    /// </para>
    /// <para>
    /// <b>Left out.</b> Elements of a reservation (OCPP 2.1 prices it apart,
    /// and an ad hoc charge reserves nothing), and the alternative URL.
    /// </para>
    /// </remarks>
    public static class DefaultTariff
    {

        #region Data

        /// <summary>
        /// The places net prices are given to: the station multiplies them
        /// by the VAT again, and should come back to the price of OCPI.
        /// </summary>
        public const Int32 NetDecimals = 6;

        #endregion


        #region ToOCPP(Tariff)

        /// <summary>
        /// The tariff of OCPP 2.1 of an ad hoc tariff of OCPI 2.3.0.
        /// </summary>
        /// <param name="Tariff">An ad hoc tariff of OCPI 2.3.0.</param>
        public static OCPPv2_1.Tariff ToOCPP(V.Tariff Tariff)

            => ToOCPP(Tariff, OCPPv2_1.Tariff_Id.Parse(IdOf(Tariff)));


        private static OCPPv2_1.Tariff ToOCPP(V.Tariff Tariff, OCPPv2_1.Tariff_Id Id)
        {

            var energy   = new List<OCPPv2_1.TariffEnergyPrice>();
            var charging = new List<OCPPv2_1.TariffTimePrice>();
            var idle     = new List<OCPPv2_1.TariffTimePrice>();
            var fixedFee = new List<OCPPv2_1.TariffFixedPrice>();

            var energyVAT   = new List<Decimal>();
            var chargingVAT = new List<Decimal>();
            var idleVAT     = new List<Decimal>();
            var fixedVAT    = new List<Decimal>();

            foreach (var element in Tariff.TariffElements)
            {

                if (element.TariffRestrictions?.Reservation is not null)
                    continue;

                var conditions = ConditionsOf(element.TariffRestrictions);

                foreach (var component in element.PriceComponents)
                {

                    var net = NetOf(Tariff, component);

                    // The step size of OCPI is in Wh for energy, in seconds
                    // for time; one is none.
                    if (component.Type == TariffDimension.ENERGY)
                    {
                        energy.  Add(new OCPPv2_1.TariffEnergyPrice(net,
                                                                   component.StepSize > 1 ? WattHour.FromWh(component.StepSize) : null,
                                                                   conditions));
                        NoteVAT(Tariff, component, energyVAT);
                    }

                    else if (component.Type == TariffDimension.TIME)
                    {
                        charging.Add(new OCPPv2_1.TariffTimePrice(PerMinute(net),
                                                                 component.StepSize > 1 ? TimeSpan.FromSeconds(component.StepSize) : null,
                                                                 conditions));
                        NoteVAT(Tariff, component, chargingVAT);
                    }

                    else if (component.Type == TariffDimension.PARKING_TIME)
                    {
                        idle.    Add(new OCPPv2_1.TariffTimePrice(PerMinute(net),
                                                                 component.StepSize > 1 ? TimeSpan.FromSeconds(component.StepSize) : null,
                                                                 conditions));
                        NoteVAT(Tariff, component, idleVAT);
                    }

                    else if (component.Type == TariffDimension.FLAT)
                    {
                        fixedFee.Add(new OCPPv2_1.TariffFixedPrice(net, conditions));
                        NoteVAT(Tariff, component, fixedVAT);
                    }

                }

            }

            return new OCPPv2_1.Tariff(
                       Id:            Id,
                       Currency:      Tariff.Currency,
                       Description:   DescriptionOf(Tariff),
                       ValidFrom:     Tariff.Start,
                       ValidTo:       Tariff.End,
                       MinCost:       PriceOf(Tariff.MinPrice),
                       MaxCost:       PriceOf(Tariff.MaxPrice),
                       FixedFee:      fixedFee.Count > 0 ? new OCPPv2_1.TariffFixed (fixedFee, TaxRatesOf(fixedVAT))    : null,
                       Energy:        energy.  Count > 0 ? new OCPPv2_1.TariffEnergy(energy,   TaxRatesOf(energyVAT))   : null,
                       ChargingTime:  charging.Count > 0 ? new OCPPv2_1.TariffTime  (charging, TaxRatesOf(chargingVAT)) : null,
                       IdleTime:      idle.    Count > 0 ? new OCPPv2_1.TariffTime  (idle,     TaxRatesOf(idleVAT))     : null
                   );

        }

        #endregion

        #region (static) ToOCPP16(Tariff)

        /// <summary>
        /// The tariff of OCPP 1.6 of the ChangeTransactionTariff of OCPP 1.6:
        /// the same as that of OCPP 2.1, a type ported to OCPP 1.6 as it is.
        /// </summary>
        public static OCPPv1_6.Tariff ToOCPP16(V.Tariff Tariff)

            => OCPPv1_6.Tariff.TryParse(ToOCPP(Tariff).ToJSON(), out var tariff, out var problem)
                   ? tariff
                   : throw new ArgumentException($"The tariff '{IdOf(Tariff)}' is no tariff of OCPP 1.6: {problem}", nameof(Tariff));

        #endregion

        #region IdOf(Tariff)

        /// <summary>
        /// The id of the tariff of OCPP 2.1: that of OCPI and a hash of what
        /// the station is given. A station may refuse a tariff whose id it
        /// holds already with other prices (DuplicateTariffId); a change of the
        /// prices is a tariff of another id. The same id is the same tariff,
        /// and need not be given again.
        /// </summary>
        /// <remarks>
        /// Not when it was last updated: OCPI takes any later time, also one
        /// less than a second later, and two changes within a second were one
        /// id - the second never given. A change of OCPI the station does not
        /// see (a reservation, an alternative URL) keeps the id.
        /// </remarks>
        public static String IdOf(V.Tariff Tariff)
        {

            var json = ToOCPP(Tariff, OCPPv2_1.Tariff_Id.Parse(Tariff.Id.ToString())).ToJSON();
            json.Remove("tariffId");

            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(json.ToString(Formatting.None)));

            return $"{Tariff.Id}@{Convert.ToHexString(hash, 0, 6).ToLowerInvariant()}";

        }

        #endregion


        #region (private static) NetOf(Tariff, Component)

        /// <summary>
        /// A price of OCPI without taxes: with taxes included, divided by its
        /// VAT where it names one.
        /// </summary>
        private static Decimal NetOf(V.Tariff          Tariff,
                                     V.PriceComponent  Component)

            => Tariff.TaxIncluded == V.TaxIncluded.Yes && Component.VAT is Decimal vat
                   ? Math.Round(Component.Price / (1 + vat / 100m), NetDecimals)
                   : Component.Price;

        #endregion

        #region (private static) PerMinute(PerHour)

        private static Decimal PerMinute(Decimal PerHour)

            => Math.Round(PerHour / 60m, NetDecimals);

        #endregion

        #region (private static) NoteVAT(Tariff, Component, VATs)

        /// <summary>
        /// The VAT of a price, where the station is to add one: not where no
        /// taxes apply, and not where a price with taxes included names none.
        /// </summary>
        private static void NoteVAT(V.Tariff          Tariff,
                                    V.PriceComponent  Component,
                                    List<Decimal>     VATs)
        {
            if (Tariff.TaxIncluded != V.TaxIncluded.NA &&
                Component.VAT is Decimal vat &&
                !VATs.Contains(vat))
            {
                VATs.Add(vat);
            }
        }

        #endregion

        #region (private static) TaxRatesOf(VATs)

        /// <summary>
        /// The tax rate of a dimension: its VAT. Where its prices name more
        /// than one, the first - OCPP 2.1 has one set of tax rates per
        /// dimension, and adds up all of them.
        /// </summary>
        private static IEnumerable<OCPPv2_1.TaxRate>? TaxRatesOf(List<Decimal> VATs)

            => VATs.Count > 0
                   ? [ new OCPPv2_1.TaxRate(OCPPv2_1.TaxType.VAT, Percentage.Parse(VATs[0])) ]
                   : null;

        #endregion

        #region (private static) PriceOf(Limit)

        private static OCPPv2_1.Price? PriceOf(V.PriceLimit? Limit)

            => Limit is V.PriceLimit limit
                   ? new OCPPv2_1.Price(limit.BeforeTaxes, limit.AfterTaxes)
                   : null;

        #endregion

        #region (private static) DescriptionOf(Tariff)

        private static OCPPv2_1.MessageContents? DescriptionOf(V.Tariff Tariff)
        {

            var texts = Tariff.TariffAltText.
                            Where (text => !String.IsNullOrWhiteSpace(text.Text)).
                            Select(text => new OCPPv2_1.MessageContent(
                                               text.Text,
                                               OCPPv2_1.Language_Id.TryParse(text.Language.ToString())
                                           )).
                            ToList();

            return texts.Count > 0
                       ? new OCPPv2_1.MessageContents(texts)
                       : null;

        }

        #endregion

        #region (private static) ConditionsOf(Restrictions)

        /// <summary>
        /// The restrictions of an element of OCPI as the conditions of a price
        /// of OCPP 2.1; null for none.
        /// </summary>
        private static OCPPv2_1.TariffConditions? ConditionsOf(V.TariffRestrictions? Restrictions)
        {

            if (Restrictions is not V.TariffRestrictions restrictions)
                return null;

            var days = restrictions.DayOfWeek.ToArray();

            var any  = restrictions.StartTime   is not null || restrictions.EndTime     is not null ||
                       restrictions.StartDate   is not null || restrictions.EndDate     is not null ||
                       days.Length > 0                                                                ||
                       restrictions.MinkWh      is not null || restrictions.MaxkWh      is not null ||
                       restrictions.MinCurrent  is not null || restrictions.MaxCurrent  is not null ||
                       restrictions.MinPower    is not null || restrictions.MaxPower    is not null ||
                       restrictions.MinDuration is not null || restrictions.MaxDuration is not null;

            if (!any)
                return null;

            return new OCPPv2_1.TariffConditions(
                       ValidFrom:       restrictions.StartDate   is { } startDate ? DateOnly.FromDateTime(startDate.DateTime) : null,
                       ValidTo:         restrictions.EndDate     is { } endDate   ? DateOnly.FromDateTime(endDate.  DateTime) : null,
                       DaysOfWeek:      days.Length > 0 ? days : null,
                       StartTimeOfDay:  restrictions.StartTime   is { } startTime ? new TimeOnly(startTime.Hour, startTime.Minute) : null,
                       EndTimeOfDay:    restrictions.EndTime     is { } endTime   ? new TimeOnly(endTime.  Hour, endTime.  Minute) : null,
                       MinEnergy:       restrictions.MinkWh      is { } minKWh    ? WattHour.FromKWh(minKWh)  : null,
                       MaxEnergy:       restrictions.MaxkWh      is { } maxKWh    ? WattHour.FromKWh(maxKWh)  : null,
                       MinCurrent:      restrictions.MinCurrent  is { } minA      ? Ampere.  FromA  (minA)    : null,
                       MaxCurrent:      restrictions.MaxCurrent  is { } maxA      ? Ampere.  FromA  (maxA)    : null,
                       MinPower:        restrictions.MinPower    is { } minKW     ? Watt.    FromKW (minKW)   : null,
                       MaxPower:        restrictions.MaxPower    is { } maxKW     ? Watt.    FromKW (maxKW)   : null,
                       MinTime:         restrictions.MinDuration,
                       MaxTime:         restrictions.MaxDuration
                   );

        }

        #endregion

    }

}
