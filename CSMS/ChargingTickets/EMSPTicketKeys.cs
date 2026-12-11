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
using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.WWCP.Node;

using cloud.charging.open.CSMS.Web;

#endregion

namespace cloud.charging.open.CSMS.ChargingTickets
{

    /// <summary>
    /// A ticket issuer of an EMSP, as the EMSP gives it at GET
    /// /api/v1/tickets/issuers (white paper "Charging Tickets", section 10.2).
    /// </summary>
    /// <param name="Algorithm">Its signature algorithm, e.g. "ML-DSA-44-Ed25519".</param>
    /// <param name="KeyId">The key id its signatures name: the SHA-256 of its certificate, hex.</param>
    /// <param name="PEM">Its certificate, as PEM.</param>
    /// <param name="NotAfter">Until when its certificate is good, where the EMSP said so.</param>
    public sealed record EMSPTicketIssuer(String           Algorithm,
                                          String           KeyId,
                                          String           PEM,
                                          DateTimeOffset?  NotAfter);


    /// <summary>
    /// What this CSMS holds of the tickets of one EMSP it is peered with over
    /// OCPI, for its stations: the ticket issuers and the status list, as the
    /// EMSP gave them (white paper "Charging Tickets", sections 10.2, 10.3 and
    /// 10.11) - and when it asked, and asks again.
    /// </summary>
    /// <param name="EMSP">The EMSP as it names itself, and the stations are told: "DE*GDF".</param>
    public sealed class EMSPTicketKeys(String EMSP)
    {

        #region Properties

        /// <summary>
        /// The EMSP as it names itself, and the stations are told: "DE*GDF".
        /// </summary>
        public String                           EMSP             { get; } = EMSP;

        /// <summary>
        /// Its ticket issuers, those whose certificates are good.
        /// </summary>
        public IReadOnlyList<EMSPTicketIssuer>  Issuers          { get; set; } = [];

        /// <summary>
        /// How long a status list of it is believed, where it said so.
        /// </summary>
        public TimeSpan?                        StatusLifetime   { get; set; }

        /// <summary>
        /// Its status list, the bytes it signed - null where it gave none yet.
        /// </summary>
        public Byte[]?                          Status           { get; set; }

        /// <summary>
        /// When the issuers were last taken from it.
        /// </summary>
        public DateTimeOffset?                  Fetched          { get; set; }

        /// <summary>
        /// When it is asked again.
        /// </summary>
        public DateTimeOffset                   NextFetch        { get; set; }

        /// <summary>
        /// How often in a row it was asked in vain.
        /// </summary>
        public Int32                            Attempts         { get; set; }

        /// <summary>
        /// Why it was asked in vain the last time, or why its status list is
        /// missing; null where all went well.
        /// </summary>
        public String?                          Problem          { get; set; }

        /// <summary>
        /// What its issuers are, in short: the SHA-256 of their algorithms, key
        /// ids and certificates - to know whether a station has them.
        /// </summary>
        public String                           IssuersHash
            => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(String.Join("\n", Issuers.Select(issuer => $"{issuer.Algorithm}\n{issuer.KeyId}\n{issuer.PEM}")))));

        /// <summary>
        /// What its status list is, in short: the SHA-256 of its bytes.
        /// </summary>
        public String?                          StatusHash
            => Status is not null
                   ? Convert.ToHexString(SHA256.HashData(Status))
                   : null;

        #endregion


        #region ToJSON(WithKeys = true)

        /// <summary>
        /// As it is kept: with the certificates and the status list - or, as a
        /// page shows it, without them.
        /// </summary>
        public JObject ToJSON(Boolean WithKeys = true)
        {

            var json = new JObject(
                           new JProperty("emsp",     EMSP),
                           new JProperty("issuers",  new JArray(Issuers.Select(issuer => {

                               var item = new JObject(
                                              new JProperty("algorithm",  issuer.Algorithm),
                                              new JProperty("kid",        issuer.KeyId)
                                          );

                               if (issuer.NotAfter is DateTimeOffset notAfter)
                                   item.Add("notAfter", notAfter.ToUniversalTime().ToString("o"));

                               if (WithKeys)
                                   item.Add("pem", issuer.PEM);

                               return item;

                           })))
                       );

            if (StatusLifetime is TimeSpan lifetime)
                json.Add("statusLifetime", (Int64) lifetime.TotalSeconds);

            if (Status is not null)
            {
                if (WithKeys)
                    json.Add("status",      Convert.ToBase64String(Status));
                json.Add("statusSize",      Status.Length);
                json.Add("statusSHA256",    StatusHash);
            }

            if (Fetched is DateTimeOffset fetched)
                json.Add("fetched", fetched.ToUniversalTime().ToString("o"));

            json.Add("nextFetch", NextFetch.ToUniversalTime().ToString("o"));

            if (Attempts > 0)
                json.Add("attempts", Attempts);

            if (Problem is not null)
                json.Add("problem", Problem);

            return json;

        }

        #endregion

        #region (static) TryParse(JSON, out Keys)

        /// <summary>
        /// What was kept of an EMSP, as ToJSON wrote it.
        /// </summary>
        public static Boolean TryParse(JObject JSON, out EMSPTicketKeys? Keys)
        {

            Keys = null;

            try
            {

                if (JSON["emsp"]?.Value<String>() is not String emsp || emsp.Length == 0)
                    return false;

                var issuers = new List<EMSPTicketIssuer>();

                foreach (var issuer in (JSON["issuers"] as JArray ?? []).OfType<JObject>())
                {

                    if (issuer["algorithm"]?.Value<String>() is not String algorithm ||
                        issuer["kid"]?.      Value<String>() is not String keyId     ||
                        issuer["pem"]?.      Value<String>() is not String pem)
                    {
                        return false;
                    }

                    issuers.Add(new EMSPTicketIssuer(
                                    algorithm,
                                    keyId,
                                    pem,
                                    DateTimeOffset.TryParse(issuer["notAfter"]?.Value<String>(), out var notAfter) ? notAfter : null
                                ));

                }

                Keys = new EMSPTicketKeys(emsp) {
                           Issuers         = issuers,
                           StatusLifetime  = JSON["statusLifetime"]?.Value<Int64?>() is Int64 seconds && seconds > 0 ? TimeSpan.FromSeconds(seconds) : null,
                           Status          = JSON["status"]?.Value<String>() is String status ? Convert.FromBase64String(status) : null,
                           Fetched         = DateTimeOffset.TryParse(JSON["fetched"]?.Value<String>(), out var fetched) ? fetched : null,
                           Problem         = JSON["problem"]?.Value<String>()
                       };

                return true;

            }
            catch (Exception)
            {
                return false;
            }

        }

        #endregion

    }


    /// <summary>
    /// Where what this CSMS holds of the EMSPs' tickets is kept, beside its
    /// configuration file: a restart gives a station that registers the
    /// issuers and the status list of before, though an EMSP is not reached.
    /// </summary>
    /// <param name="Path">The file.</param>
    public sealed class EMSPTicketKeysStore(String Path)
    {

        #region Properties

        /// <summary>
        /// The file.
        /// </summary>
        public String  Path    { get; } = Path;

        /// <summary>
        /// What went wrong reading or writing it.
        /// </summary>
        public event Action<String>? OnProblem;

        #endregion


        #region Load()

        /// <summary>
        /// What was kept; nothing where there is no file. A file that cannot be
        /// read is put aside: every EMSP is asked again.
        /// </summary>
        public IReadOnlyList<EMSPTicketKeys> Load()
        {

            if (!File.Exists(Path))
                return [];

            try
            {

                var text = File.ReadAllText(Path);

                if (String.IsNullOrWhiteSpace(text))
                    return [];

                using var reader = new JsonTextReader(new StringReader(text)) { DateParseHandling = DateParseHandling.None };

                var kept = new List<EMSPTicketKeys>();

                foreach (var entry in (JObject.Load(reader)["emsps"] as JArray ?? []).OfType<JObject>())
                {
                    if (EMSPTicketKeys.TryParse(entry, out var keys))
                        kept.Add(keys!);
                    else
                        OnProblem?.Invoke($"An EMSP's ticket issuers in '{Path}' could not be read, and are asked for again.");
                }

                return kept;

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

                OnProblem?.Invoke($"'{Path}' could not be read, and was put aside as '{aside}': {e.Message} Every EMSP is asked for its ticket issuers again.");

                return [];

            }

        }

        #endregion

        #region Save(Keys)

        /// <summary>
        /// Keep what is held of the EMSPs, as a whole.
        /// </summary>
        public void Save(IEnumerable<EMSPTicketKeys> Keys)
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
                        new JProperty("emsps", new JArray(Keys.OrderBy(keys => keys.EMSP, StringComparer.Ordinal).Select(keys => keys.ToJSON())))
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
