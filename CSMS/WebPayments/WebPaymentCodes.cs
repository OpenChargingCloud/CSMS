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

using System.Security.Cryptography;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.CSMS.Configuration;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// What a code out of a scanned URL is.
    /// </summary>
    public enum CodeVerdict
    {

        /// <summary>
        /// One the station is showing now, or showed a moment ago, or is about
        /// to show.
        /// </summary>
        Valid,

        /// <summary>
        /// One the station showed a while ago: scanned, then left lying.
        /// </summary>
        Expired,

        /// <summary>
        /// One this station never showed - or none at all.
        /// </summary>
        Invalid

    }


    /// <summary>
    /// The check of the one-time password a charging station puts into the
    /// URL of its QR code.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The station's own arithmetic.</b> Hermod's TOTPGenerator, with the
    /// secret, validity and length of the station's entry, and its defaults
    /// for the rest - the alphabet, the hash -, as the station's
    /// WebPaymentURL works it out. A code is good where it is the one before,
    /// the one now or the one next, as the station's own IsOneOfOurPasswords
    /// has it: a code read in the last second of its slot still opens the
    /// page, and the clocks of station and CSMS may be a slot apart.
    /// </para>
    /// <para>
    /// <b>Expired is worth saying.</b> Somebody who scanned the code and
    /// opened the page a few minutes later did nothing wrong and should be
    /// told to scan again, not that their code is wrong. A code that matches
    /// a slot of the last <see cref="ExpiredSlots"/> is said to have run out;
    /// that tells nobody anything they did not have: they held a good code.
    /// </para>
    /// <para>
    /// Every comparison is in constant time, and every one is made: a secret
    /// is being compared, and comparing it carefully costs nothing.
    /// </para>
    /// </remarks>
    public static class WebPaymentCodes
    {

        #region Data

        /// <summary>
        /// How many slots before the one before a code counts as run out
        /// rather than wrong.
        /// </summary>
        public const Int32 ExpiredSlots = 20;

        #endregion


        #region Check(Station, Code, Now)

        /// <summary>
        /// Whether the given code is one the given station is showing.
        /// </summary>
        /// <param name="Station">The station's entry, with its secret.</param>
        /// <param name="Code">The code out of the URL.</param>
        /// <param name="Now">The time to check against.</param>
        public static CodeVerdict Check(WebPaymentStation  Station,
                                        String?            Code,
                                        DateTimeOffset     Now)
        {

            if (String.IsNullOrWhiteSpace(Code))
                return CodeVerdict.Invalid;

            var given = Code.Trim();

            // Its length is no secret - the display shows it to everybody -,
            // and a code of the wrong length is none of the station's.
            if (given.Length != Station.Length)
                return CodeVerdict.Invalid;

            var (previous, current, next, _, _) = TOTPGenerator.GenerateTOTPs(
                                                      Station.SharedSecret,
                                                      Station.Validity,
                                                      Station.Length,
                                                      TOTPTimestamp: Now
                                                  );

            if (Same(given, previous) | Same(given, current) | Same(given, next))
                return CodeVerdict.Valid;

            var expired = false;

            for (var slot = 2; slot <= ExpiredSlots + 1; slot++)
            {

                var (_, earlier, _, _, _) = TOTPGenerator.GenerateTOTPs(
                                                Station.SharedSecret,
                                                Station.Validity,
                                                Station.Length,
                                                TOTPTimestamp: Now - Station.Validity * slot
                                            );

                expired |= Same(given, earlier);

            }

            return expired
                       ? CodeVerdict.Expired
                       : CodeVerdict.Invalid;

        }

        #endregion

        #region (private static) Same(A, B)

        private static Boolean Same(String A, String B)

            => CryptographicOperations.FixedTimeEquals(
                   Encoding.UTF8.GetBytes(A),
                   Encoding.UTF8.GetBytes(B)
               );

        #endregion

    }

}
