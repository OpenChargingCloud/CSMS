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

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// Whether a changed ad hoc tariff is cheaper for a charge that runs: then
    /// the charge is given it at once, without anybody asking.
    /// </summary>
    /// <remarks>
    /// Cheaper is the same tariff at lower prices: the same elements with the
    /// same restrictions, each with the same dimensions in the same order and
    /// the same VAT, no price and no step size higher and at least one lower -
    /// or a least price lower or gone, a most price lower or new. Whether a
    /// tariff built otherwise is cheaper depends on how the charge goes on,
    /// which nobody knows: it is not given by itself, only by hand.
    /// </remarks>
    public static class CheaperTariff
    {

        #region IsCheaper(New, Old)

        /// <summary>
        /// Whether the new tariff costs less than the old one in some part of
        /// any charge, and more in none.
        /// </summary>
        public static Boolean IsCheaper(V.Tariff  New,
                                        V.Tariff  Old)
        {

            if (New.Currency    != Old.Currency ||
                New.TaxIncluded != Old.TaxIncluded)
            {
                return false;
            }

            var newElements  = New.TariffElements.ToArray();
            var oldElements  = Old.TariffElements.ToArray();

            if (newElements.Length != oldElements.Length)
                return false;

            var lower = false;

            for (var e = 0; e < newElements.Length; e++)
            {

                if (!SameRestrictions(newElements[e].TariffRestrictions, oldElements[e].TariffRestrictions))
                    return false;

                var newPrices = newElements[e].PriceComponents.ToArray();
                var oldPrices = oldElements[e].PriceComponents.ToArray();

                if (newPrices.Length != oldPrices.Length)
                    return false;

                for (var p = 0; p < newPrices.Length; p++)
                {

                    if (newPrices[p].Type != oldPrices[p].Type ||
                        newPrices[p].VAT  != oldPrices[p].VAT)
                    {
                        return false;
                    }

                    if (newPrices[p].Price    > oldPrices[p].Price ||
                        newPrices[p].StepSize > oldPrices[p].StepSize)
                    {
                        return false;
                    }

                    if (newPrices[p].Price    < oldPrices[p].Price ||
                        newPrices[p].StepSize < oldPrices[p].StepSize)
                    {
                        lower = true;
                    }

                }

            }

            // The least a charge costs: none, or none above the old one.
            if (New.MinPrice is V.PriceLimit newMin)
            {

                if (Old.MinPrice is not V.PriceLimit oldMin || Above(newMin, oldMin))
                    return false;

                if (Above(oldMin, newMin))
                    lower = true;

            }
            else if (Old.MinPrice.HasValue)
                lower = true;

            // The most a charge costs: where there was one, one not above it.
            if (Old.MaxPrice is V.PriceLimit oldMax)
            {

                if (New.MaxPrice is not V.PriceLimit newMax || Above(newMax, oldMax))
                    return false;

                if (Above(oldMax, newMax))
                    lower = true;

            }
            else if (New.MaxPrice.HasValue)
                lower = true;

            return lower;

        }

        #endregion


        #region (private static) SameRestrictions(New, Old) / Above(Limit, Than)

        private static Boolean SameRestrictions(V.TariffRestrictions?  New,
                                                V.TariffRestrictions?  Old)

            => New is null || Old is null
                   ? New is null && Old is null
                   : JToken.DeepEquals(New.ToJSON(), Old.ToJSON());

        /// <summary>
        /// Whether a limit is above another: before taxes, or after them where
        /// both say.
        /// </summary>
        private static Boolean Above(V.PriceLimit  Limit,
                                     V.PriceLimit  Than)

            => Limit.BeforeTaxes > Than.BeforeTaxes ||
               (Limit.AfterTaxes is Decimal after && Than.AfterTaxes is Decimal than && after > than);

        #endregion

    }

}
