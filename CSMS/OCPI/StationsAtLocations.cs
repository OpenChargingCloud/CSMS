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

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logging;

using cloud.charging.open.CSMS.Web;

#endregion

namespace cloud.charging.open.CSMS.OCPI
{

    /// <summary>
    /// Which charging stations stand at which location of this operator, for
    /// one version of OCPI: what turns the StatusNotification of a station into
    /// the status of an EVSE a roaming partner is shown, and an EVSE a partner
    /// asks to unlock back into a station.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Kept apart from the location.</b> A location in OCPI has no field for
    /// the charging stations behind it - it has EVSEs, which are what a driver
    /// sees - and the names this operator's stations connect under are nothing
    /// a roaming partner is to be told. So they are not written into the
    /// location the OCPI library keeps and pushes, but here, into a small file
    /// of their own beside the library's files: written whole, through a
    /// temporary file, whenever a location is published or withdrawn, and read
    /// back when this CSMS starts.
    /// </para>
    /// <para>
    /// A station stands at one location. Named at a second one, it is the
    /// first that the station's EVSEs are shown at, as long as that one is
    /// there.
    /// </para>
    /// </remarks>
    public sealed class StationsAtLocations
    {

        #region Data

        private readonly Dictionary<Location_Id, IReadOnlyList<NetworkingNode_Id>>  stations    = [];
        private readonly Object                                                     updateLock  = new ();

        #endregion

        #region Properties

        /// <summary>
        /// Where they are kept.
        /// </summary>
        public String  Path    { get; }

        #endregion

        #region Events

        /// <summary>
        /// Something happened here that belongs in the log of the CSMS.
        /// </summary>
        public event Action<LogLevel, String>? OnNotice;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The stations at the locations, kept in the given file. Nothing is
        /// read until <see cref="Load"/>.
        /// </summary>
        /// <param name="Path">The file they are kept in.</param>
        public StationsAtLocations(String Path)
        {
            this.Path = System.IO.Path.GetFullPath(Path);
        }

        #endregion


        #region At(Location)

        /// <summary>
        /// The charging stations that stand at a location, in the order they
        /// were named; none where nobody named any.
        /// </summary>
        /// <param name="Location">The location.</param>
        public IReadOnlyList<NetworkingNode_Id> At(Location_Id Location)
        {
            lock (updateLock)
            {
                return stations.TryGetValue(Location, out var atLocation)
                           ? atLocation
                           : [];
            }
        }

        #endregion

        #region LocationsOf(Station)

        /// <summary>
        /// The locations a charging station was named at - one, as a rule -, in
        /// the order of their identifications.
        /// </summary>
        /// <param name="Station">The charging station, by the name it connects under.</param>
        public IReadOnlyList<Location_Id> LocationsOf(NetworkingNode_Id Station)
        {
            lock (updateLock)
            {
                return [.. stations.Where  (location => location.Value.Contains(Station)).
                                    Select (location => location.Key).
                                    OrderBy(location => location.ToString(), StringComparer.Ordinal)];
            }
        }

        #endregion

        #region Set(Location, Stations)

        /// <summary>
        /// Say which charging stations stand at a location, and write it down:
        /// none forgets the location.
        /// </summary>
        /// <param name="Location">The location.</param>
        /// <param name="Stations">The stations there, by the names they connect under.</param>
        public void Set(Location_Id                       Location,
                        IReadOnlyList<NetworkingNode_Id>  Stations)
        {
            lock (updateLock)
            {

                if (Stations.Count == 0)
                {
                    if (!stations.Remove(Location))
                        return;
                }
                else
                    stations[Location] = [.. Stations.Distinct()];

                Save();

            }
        }

        #endregion

        #region Remove(Location)

        /// <summary>
        /// Forget the stations of a location that was withdrawn.
        /// </summary>
        /// <param name="Location">The location.</param>
        public void Remove(Location_Id Location)

            => Set(Location, []);

        #endregion


        #region Load()

        /// <summary>
        /// Read the file, where there is one; one that cannot be read is moved
        /// aside, said so, and started over.
        /// </summary>
        public void Load()
        {

            lock (updateLock)
            {

                stations.Clear();

                if (!File.Exists(Path))
                    return;

                try
                {

                    var text = File.ReadAllText(Path);

                    if (String.IsNullOrWhiteSpace(text))
                        return;

                    using var reader = new JsonTextReader(new StringReader(text)) { DateParseHandling = DateParseHandling.None };

                    foreach (var location in JObject.Load(reader)["locations"] as JObject ?? [])
                    {

                        if (!Location_Id.TryParse(location.Key, out var locationId))
                            continue;

                        var atLocation = (location.Value as JArray ?? []).
                                             Select (station => NetworkingNode_Id.TryParse(station.Value<String>() ?? "", out var stationId) ? stationId : (NetworkingNode_Id?) null).
                                             Where  (station => station.HasValue).
                                             Select (station => station!.Value).
                                             ToArray();

                        if (atLocation.Length > 0)
                            stations[locationId] = atLocation;

                    }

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

                    stations.Clear();

                    OnNotice?.Invoke(LogLevel.Warning,
                                     $"'{Path}' could not be read, and was put aside as '{aside}': {e.Message} " +
                                     "No charging station stands at any location until they are named again, and their EVSEs are not told to the roaming partners.");

                }

            }

        }

        #endregion

        #region (private) Save()

        private void Save()
        {

            try
            {

                var directory = System.IO.Path.GetDirectoryName(Path);

                if (!String.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);

                var temporary = Path + ".tmp";

                OwnerOnlyFile.Write(
                    temporary,
                    new JObject(
                        new JProperty("locations", new JObject(
                            stations.OrderBy(location => location.Key.ToString(), StringComparer.Ordinal).
                                     Select (location => new JProperty(location.Key.ToString(),
                                                                       new JArray(location.Value.Select(station => station.ToString())))))
                        )
                    ).ToString(Formatting.Indented) + Environment.NewLine,
                    problem => OnNotice?.Invoke(LogLevel.Warning, problem)
                );

                File.Move(temporary, Path, overwrite: true);

            }
            catch (Exception e)
            {
                OnNotice?.Invoke(LogLevel.Warning, $"'{Path}' could not be written: {e.Message}");
            }

        }

        #endregion

    }

}
