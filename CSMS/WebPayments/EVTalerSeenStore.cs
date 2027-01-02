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

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.POI;

using cloud.charging.open.CSMS.Web;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// What the roaming network was seen to say last of its prices, between
    /// starts: one file, written whole through a temporary one, readable by
    /// this program's user alone - as the payment sessions are.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Not verified again.</b> The signatures of the price statements were
    /// verified when they were seen and are not when the file is read: whoever
    /// can write it can have a price forgotten, or a right one refused.
    /// </para>
    /// <para>
    /// <b>A file that cannot be read</b> is put aside and said so: from then
    /// on the first price seen is taken, also an older one. No file at all is
    /// what a first start finds, and nothing to say.
    /// </para>
    /// </remarks>
    public sealed class EVTalerSeenStore(String Path)
    {

        #region Data

        private readonly Lock     saving  = new ();
        private          String?  written;

        #endregion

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
        /// What was seen by the last write; nothing where there is no file.
        /// </summary>
        public LastSeenVersions Load()
        {

            if (!File.Exists(Path))
                return new LastSeenVersions();

            String? problem;

            try
            {

                // An empty file is none this program wrote: it is said, too.
                if (LastSeenVersions.TryParse(File.ReadAllText(Path), out var seen, out problem))
                {

                    lock (saving)
                        written = TextOf(seen);

                    return seen;

                }

            }
            catch (Exception e)
            {
                problem = e.Message;
            }

            var aside    = Path + ".unreadable";
            var putAside = $"and was put aside as '{aside}'";

            try
            {
                File.Move(Path, aside, overwrite: true);
            }
            catch (Exception e)
            {
                putAside = $"and could not be put aside as '{aside}' either ({e.Message})";
            }

            OnProblem?.Invoke($"'{Path}' could not be read, {putAside}: {problem} " +
                              "What the roaming network said last of its EV Taler prices is not known any more: the first price seen from now on is taken, also an older one.");

            return new LastSeenVersions();

        }

        #endregion

        #region Save(Seen)

        /// <summary>
        /// Write what was seen by now, where it is not what the file says
        /// already.
        /// </summary>
        /// <returns>Whether the file says it now.</returns>
        public Boolean Save(LastSeenVersions Seen)
        {

            // Read under the lock: of two calls at once, the later one never
            // writes what was seen earlier.
            lock (saving)
            {

                var text = TextOf(Seen);

                if (text == written)
                    return true;

                try
                {

                    var directory = System.IO.Path.GetDirectoryName(Path);

                    if (!String.IsNullOrEmpty(directory))
                        OwnerOnly.Directory(directory, problem => OnProblem?.Invoke(problem));

                    var temporary = Path + ".tmp";

                    OwnerOnlyFile.Write(temporary, text, problem => OnProblem?.Invoke(problem));

                    File.Move(temporary, Path, overwrite: true);

                    written = text;

                    return true;

                }
                catch (Exception e)
                {

                    OnProblem?.Invoke($"'{Path}' could not be written: {e.Message} " +
                                      "What the roaming network said last of its EV Taler prices is known until this CSMS stops, and written at the next price seen.");

                    return false;

                }

            }

        }

        #endregion


        #region (private static) TextOf(Seen)

        private static String TextOf(LastSeenVersions Seen)

            => Seen.ToJSON().ToString(Formatting.Indented) + Environment.NewLine;

        #endregion

    }

}
