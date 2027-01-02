/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.WWCP.Node;

using cloud.charging.open.CSMS.Web;

#endregion

namespace cloud.charging.open.CSMS.RoamingCharges
{

    /// <summary>
    /// The transactions started with a card of a roaming partner, between
    /// starts: one file, written whole through a temporary one, readable by
    /// this program's user alone - as the payment sessions are.
    /// </summary>
    /// <remarks>
    /// A file that cannot be read is put aside rather than overwritten: it
    /// holds what EMSPs owe for.
    /// </remarks>
    public sealed class CardChargeStore(String Path)
    {

        #region Properties

        /// <summary>
        /// Where the file is.
        /// </summary>
        public String  Path    { get; } = Path;

        /// <summary>
        /// What went wrong reading or writing it.
        /// </summary>
        public event Action<String>? OnProblem;

        #endregion


        #region Load()

        /// <summary>
        /// The charges in the file; none where there is no file.
        /// </summary>
        public IReadOnlyList<CardCharge> Load()
        {

            if (!File.Exists(Path))
                return [];

            try
            {

                var text = File.ReadAllText(Path);

                if (String.IsNullOrWhiteSpace(text))
                    return [];

                // Timestamps stay text: the charge reads them as written.
                using var reader = new JsonTextReader(new StringReader(text)) { DateParseHandling = DateParseHandling.None, FloatParseHandling = FloatParseHandling.Decimal };

                var charges = new List<CardCharge>();

                foreach (var entry in (JObject.Load(reader)["charges"] as JArray ?? []).OfType<JObject>())
                {
                    if (CardCharge.TryParse(entry, out var charge))
                        charges.Add(charge!);
                    else
                        OnProblem?.Invoke($"A charge of a card in '{Path}' could not be read, and is let go of: '{entry["transactionId"]}' of '{entry["station"]}'");
                }

                return charges;

            }
            catch (Exception e)
            {

                var aside = Path + ".unreadable";

                try
                {
                    File.Move(Path, aside, overwrite: true);
                }
                catch (Exception)
                { }

                OnProblem?.Invoke($"'{Path}' could not be read, and was put aside as '{aside}': {e.Message} " +
                                  "The charges of cards kept in it are not followed any more, and their charge detail records not sent again.");

                return [];

            }

        }

        #endregion

        #region Save(Charges)

        /// <summary>
        /// Write the given charges, and nothing else.
        /// </summary>
        public void Save(IEnumerable<CardCharge> Charges)
        {

            try
            {

                var directory = System.IO.Path.GetDirectoryName(Path);

                if (!String.IsNullOrEmpty(directory))
                    OwnerOnly.Directory(directory, problem => OnProblem?.Invoke(problem));

                var temporary = Path + ".tmp";

                OwnerOnlyFile.Write(
                    temporary,
                    new JObject(
                        new JProperty("charges", new JArray(Charges.OrderBy(charge => charge.Seen).Select(charge => charge.ToJSON())))
                    ).ToString(Formatting.Indented) + Environment.NewLine,
                    problem => OnProblem?.Invoke(problem)
                );

                File.Move(temporary, Path, overwrite: true);

            }
            catch (Exception e)
            {
                OnProblem?.Invoke($"'{Path}' could not be written: {e.Message}");
            }

        }

        #endregion

    }

}
