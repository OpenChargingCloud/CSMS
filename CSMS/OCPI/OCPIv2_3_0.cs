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

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.OCPI.Transport;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logging;

using cloud.charging.open.CSMS.ChargingTickets;
using cloud.charging.open.CSMS.WebPayments;

using V        = cloud.charging.open.protocols.OCPIv2_3_0;
using VHTTP    = cloud.charging.open.protocols.OCPIv2_3_0.CPO.HTTP;
using OCPPv2_1 = cloud.charging.open.protocols.OCPPv2_1;

#endregion

namespace cloud.charging.open.CSMS.OCPI
{

    /// <summary>
    /// OCPI 2.3.0, as this charge point operator speaks it.
    /// </summary>
    /// <remarks>
    /// The same parties, the same registration and the same base64 encoded
    /// tokens as 2.2.1; what it adds is on the location - parking places, a
    /// help phone - which this operator does not fill in.
    ///
    /// Offered only where the file asks for it, so that two of these on one
    /// bench meet on the version both sides have been run against. See
    /// <see cref="Configuration.OCPIConfiguration.DefaultVersions"/>.
    ///
    /// The one version whose locations are more than a place on a map: it
    /// knows which charging stations stand at them, shows their EVSEs as the
    /// stations say they stand, tells its partners whenever that changes, and
    /// unlocks a connector a partner asks it to (see CSMS.EVSEs.cs).
    /// </remarks>
    public sealed class OCPIv2_3_0 : OCPIVersion
    {

        #region Data

        /// <summary>
        /// The file the charging stations at the locations of this version are
        /// kept in, beside the files of the OCPI library.
        /// </summary>
        public const String  StationsFileName   = "ocpi-2.3.0-stations-at-locations.json";

        /// <summary>
        /// The longest uid an EVSE may have in OCPI: string(36).
        /// </summary>
        public const Int32   MaxEVSEUIdLength   = 36;

        /// <summary>
        /// What an EVSE ID of eMI3 looks like - "DE*GEF*ECS001*1" -, the
        /// "evse_id" a driver is shown and an EMSP looks an EVSE up by: an
        /// EVSE whose station is named otherwise has none.
        /// </summary>
        private static readonly Regex  eMI3EVSEId  = new ("^[A-Z]{2}\\*?[A-Z0-9]{3}\\*?E[A-Z0-9][A-Z0-9\\*]{0,30}$",
                                                          RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private readonly V.CommonAPI          commonAPI;
        private readonly V.CPO_HTTPAPI        cpoAPI;
        private readonly StationsAtLocations  stations;

        /// <summary>
        /// One change of an EVSE at a time, and the partners told of it before
        /// the next: in the order the stations said it.
        /// </summary>
        private readonly SemaphoreSlim        evseLock   = new (1, 1);

        #endregion

        #region Properties

        public override Version_Id  Id
            => V.Version.Id;

        /// <summary>
        /// The library's Common API for this version.
        /// </summary>
        public V.CommonAPI    CommonAPI
            => commonAPI;

        /// <summary>
        /// The library's CPO API for this version.
        /// </summary>
        public V.CPO_HTTPAPI  CPOAPI
            => cpoAPI;

        /// <summary>
        /// Which charging stations stand at which location of this version.
        /// </summary>
        public StationsAtLocations  StationsAtLocations
            => stations;

        #endregion

        #region Constructor(s)

        public OCPIv2_3_0(CSMS           CSMS,
                          CommonHTTPAPI  BaseAPI,
                          String         Directory)

            : base(CSMS)

        {

            commonAPI = new V.CommonAPI(

                            OurPartyData:              [
                                                           new V.PartyData(
                                                               CSMS.PartyId,
                                                               Role.CPO,
                                                               CSMS.BusinessDetails,
                                                               CSMS.OCPI.AllowDowngrades
                                                           )
                                                       ],
                            DefaultPartyId:            CSMS.PartyId,

                            BaseAPI:                   BaseAPI,

                            // Only in the URLs it advertises, never in the paths
                            // it serves: see CSMS.OCPI.cs for why.
                            AdditionalURLPathPrefix:   CSMS.ExtAPI.RootPath,

                            HTTPServerName:            $"OpenChargingCloud CSMS v{CSMS.Version}",
                            HTTPServiceName:           $"OpenChargingCloud CSMS v{CSMS.Version}",

                            LoggingPath:               Directory,
                            DisableLogging:            true

                        );

            cpoAPI    = new V.CPO_HTTPAPI(

                            CommonAPI:                 commonAPI,
                            AllowDowngrades:           CSMS.OCPI.AllowDowngrades,

                            HTTPServerName:            $"OpenChargingCloud CSMS v{CSMS.Version}",
                            HTTPServiceName:           $"OpenChargingCloud CSMS v{CSMS.Version}",

                            LoggingPath:               Directory,
                            DisableLogging:            true

                        );

            // Beside the library's files, and read back at the start, as they
            // are: a station that was named at a location yesterday stands
            // there today.
            stations  = new StationsAtLocations(Path.Combine(Directory, StationsFileName));
            stations.OnNotice += (level, message) => CSMS.Log.Log(level, message, "ocpi", "locations");
            stations.Load();

            WireEvents();

        }

        #endregion

        #region (private) WireEvents()

        /// <summary>
        /// What of this version ends up in the event log.
        /// </summary>
        private void WireEvents()
        {

            var log = CSMS.Log;

            #region The credentials handshake

            commonAPI.OnPostCredentialsResponse   += new V.OCPIResponseLogHandler((timestamp, api, request, response, cancellationToken) => {
                LogHandshake("registered with", request, response);
                return Task.CompletedTask;
            });

            commonAPI.OnPutCredentialsResponse    += new V.OCPIResponseLogHandler((timestamp, api, request, response, cancellationToken) => {
                LogHandshake("renewed its registration with", request, response);
                return Task.CompletedTask;
            });

            commonAPI.OnDeleteCredentialsResponse += new V.OCPIResponseLogHandler((timestamp, api, request, response, cancellationToken) => {
                LogHandshake("unregistered from", request, response);
                return Task.CompletedTask;
            });

            #endregion

            #region A line the file of the partners refused

            // The change is taken back - or, a registration a partner accepted,
            // kept and written down later. The file, why and the command; not
            // the line, which holds tokens.
            commonAPI.OnRemotePartyNotSaved += (timestamp, command, fileName, exception) => {
                log.Exception(exception, $"OCPI {Label}: '{fileName}' could not be written ({command})", "ocpi", "files");
                return Task.CompletedTask;
            };

            #endregion

            #region What the partners push

            // The mirror image of the EMSP side: what arrives here are the
            // tokens of somebody else's customers, and what leaves are this
            // operator's locations.
            commonAPI.OnTokenStatusAdded    += tokenStatus => { LogToken(tokenStatus, "pushed");  return Task.CompletedTask; };
            commonAPI.OnTokenStatusChanged  += tokenStatus => { LogToken(tokenStatus, "changed"); return Task.CompletedTask; };

            #endregion

            #region The commands of the partners

            // A connector a partner asks to have unlocked, over HTTP - POSTed
            // to the commands module - or over its line (see AnswerOverTheLine):
            // the library answers ACCEPTED at once, and sends what comes of it
            // after, as OCPI has it.
            cpoAPI.OnUnlockConnectorCommand += (remotePartyId, from, to, command) => UnlockConnector(remotePartyId, command);

            #endregion


            void LogHandshake(String What, V.OCPIRequest Request, V.OCPIResponse Response)
            {

                var who     = Request.RemoteParty?.Id.ToString() ?? $"somebody at {Request.HTTPRequest.RemoteSocket}";
                var worked  = Response.StatusCode == StatusCode.Success;

                if (CSMS.OCPI.Logging?.Requests == false && worked)
                    return;

                log.Log(
                    worked ? LogLevel.Notice : LogLevel.Warning,
                    worked
                        ? $"The roaming partner {who} {What} this operator (OCPI 2.3.0)."
                        : $"The roaming partner {who} tried to {What.Split(' ')[0]} this operator and was answered {Response.StatusCode}: {Response.StatusMessage} (OCPI 2.3.0).",
                    "ocpi", "credentials", "partner"
                );

            }

            void LogToken(V.TokenStatus TokenStatus, String How)
            {

                if (CSMS.OCPI.Logging?.Requests == false)
                    return;

                log.Info(
                    $"The token '{TokenStatus.Token.Id}' of {TokenStatus.Token.CountryCode}-{TokenStatus.Token.PartyId} was {How} (OCPI 2.3.0).",
                    "ocpi", "tokens", "partner"
                );

            }

        }

        #endregion


        #region Roaming partners

        public override IEnumerable<RemoteParty_Id> UnsavedRemoteParties
            => commonAPI.UnsavedRemoteParties;


        public override IEnumerable<RemotePartySummary> RemoteParties

            => commonAPI.RemoteParties.Select(party => {

                   var roles = party.Roles.ToArray();
                   var role  = roles.Length > 0 ? roles[0] : (CredentialsRole?) null;

                   return Summarize(
                              party,
                              role?.PartyId.CountryCode ?? party.Id.CountryCode,
                              role?.PartyId.PartyId     ?? party.Id.PartyId,
                              role?.Role                ?? party.Id.Role,
                              role?.BusinessDetails     ?? new BusinessDetails(party.Id.ToString())
                          );

               });


        public override async Task<OCPIOperationResult> AddRemoteParty(RemotePartySpec Spec)
        {

            var roles = new[] {
                            new CredentialsRole(
                                Spec.CountryCode,
                                Spec.PartyId,
                                Spec.Role,
                                new BusinessDetails(Spec.Name, Spec.Website),
                                AllowDowngrades: false
                            )
                        };

            var result = Spec.CanRegister

                             ? await commonAPI.AddRemoteParty(
                                         Id:                                Spec.Id,
                                         CredentialsRoles:                  roles,
                                         LocalAccessToken:                  Spec.OurToken,
                                         RemoteVersionsURL:                 Spec.TheirVersionsURL!.Value,
                                         RemoteAccessToken:                 Spec.TheirToken!.Value,
                                         RemoteAccessTokenBase64Encoding:   true,
                                         LocalAccessStatus:                 AccessStatus.ALLOWED,
                                         RemoteStatus:                      RemoteAccessStatus.ONLINE,
                                         Status:                            PartyStatus.ENABLED
                                     )

                             : await commonAPI.AddRemoteParty(
                                         Id:                                Spec.Id,
                                         CredentialsRoles:                  roles,
                                         LocalAccessToken:                  Spec.OurToken,
                                         LocalAccessStatus:                 AccessStatus.ALLOWED,
                                         Status:                            PartyStatus.ENABLED
                                     );

            return result.IsSuccess
                       ? OCPIOperationResult.Ok($"The roaming partner '{Spec.Id}' was added on OCPI {Label}.")
                       : OCPIOperationResult.Failed(
                             result.ErrorResponse ?? "The library declined to add the roaming partner and did not say why.",
                             result.NotSaved
                         );

        }


        public override async Task<OCPIOperationResult> RemoveRemoteParty(RemoteParty_Id Id)
        {

            var result = await commonAPI.TryRemoveRemoteParty(Id);

            return result.IsSuccess
                       ? OCPIOperationResult.Ok($"The roaming partner '{Id}' was removed from OCPI {Label}.")
                       : OCPIOperationResult.Failed(
                             result.ErrorResponse ?? "The library declined to remove the roaming partner and did not say why.",
                             result.NotSaved
                         );

        }


        public override async Task<OCPIOperationResult> Register(RemoteParty_Id Id)
        {

            if (!commonAPI.TryGetRemoteParty(Id, out var party))
                return OCPIOperationResult.Failed($"There is no roaming partner '{Id}' on OCPI 2.3.0.");

            var client = cpoAPI.GetEMSPClient(party, AllowCachedClients: false);

            if (client is null)
                return OCPIOperationResult.Failed($"'{Id}' has not handed out a token and a versions URL, so there is nowhere to send this operator's credentials.");

            var result = await client.TryRegister();

            var outcome = DescribeRegistration(
                              Id,
                              result.Response.StatusCode,
                              result.Response.StatusMessage,
                              result.Response.Data is not null,
                              result.NotSaved,
                              result.Reason
                          );

            // Registered: now the partner can be told this operator's locations.
            if (outcome.Success)
                await PushAllLocations();

            return outcome;

        }

        #endregion

        #region What this operator publishes

        /// <summary>
        /// The charging locations of this operator, as the library writes
        /// them - and, in front, the charging stations that stand there, which
        /// is for the page and not for a partner.
        /// </summary>
        public override IEnumerable<JObject> Locations

            => commonAPI.GetLocations(CSMS.PartyId).Select(location => WithVersion(
                                                                           location.ToJSON(),
                                                                           new JProperty("stations", new JArray(stations.At(location.Id).Select(station => station.ToString())))
                                                                       ));

        public override IEnumerable<JObject> Tariffs
            => commonAPI.GetTariffs  (CSMS.PartyId).Select(tariff   => WithVersion(tariff.  ToJSON()));

        public override IEnumerable<JObject> Sessions
            => commonAPI.GetSessions (CSMS.PartyId).Select(session  => WithVersion(session. ToJSON()));

        /// <summary>
        /// The charge detail records of this operator, those of the
        /// transactions started with a charging ticket among them (see
        /// CSMS.ChargingTickets.cs).
        /// </summary>
        /// <remarks>
        /// As a CPO the library keeps each under the party of its token - the
        /// EMSP it is for - and not under this operator's: they are found by
        /// the party that made them.
        /// </remarks>
        public override IEnumerable<JObject> CDRs
            => commonAPI.GetCDRs     (cdr => cdr.CountryCode == CSMS.PartyId.CountryCode &&
                                             cdr.PartyId     == CSMS.PartyId.PartyId).
                         Select      (cdr => WithVersion(cdr.ToJSON()));


        public override Boolean HasLocation(Location_Id Id)
            => commonAPI.GetLocations(CSMS.PartyId).Any(location => location.Id == Id);


        public override async Task<String?> AddLocation(LocationSpec Spec)
        {

            var result = await commonAPI.AddLocation(
                                   new V.Location(
                                       CSMS.PartyId.CountryCode,
                                       CSMS.PartyId.PartyId,
                                       Spec.Id,
                                       Spec.Publish,
                                       Spec.Address,
                                       Spec.City,
                                       Spec.Country,
                                       Spec.Coordinates,
                                       Spec.TimeZone,
                                       Name:        Spec.Name,
                                       PostalCode:  Spec.PostalCode,
                                       Operator:    CSMS.BusinessDetails
                                   )
                               );

            if (!result.IsSuccess)
                return result.ErrorResponse ?? "The library declined to add the location and did not say why.";

            // Before it is pushed: a station that says how it stands the moment
            // after is a station of this location.
            stations.Set(Spec.Id, Spec.Stations);

            await PushToPartners(Spec.Id);

            return null;

        }


        public override async Task<Boolean> RemoveLocation(Location_Id Id)
        {

            var location = commonAPI.GetLocations(CSMS.PartyId).FirstOrDefault(location => location.Id == Id);

            if (location is null)
                return false;

            var result = await commonAPI.RemoveLocation(location);

            if (result.IsSuccess)
                stations.Remove(Id);

            return result.IsSuccess;

        }

        #endregion

        #region The charging stations behind the locations

        public override Boolean KeepsStations
            => true;

        public override IReadOnlyList<NetworkingNode_Id> StationsAt(Location_Id Id)
            => stations.At(Id);


        #region (static) EVSEUIdOf(Station, EVSEId)

        /// <summary>
        /// The uid of the EVSE of OCPI that the given EVSE of a charging station
        /// is: "CS001-1".
        /// </summary>
        /// <param name="Station">The charging station, by the name it connects under.</param>
        /// <param name="EVSEId">The EVSE of the station, as OCPP counts them: from 1.</param>
        public static String EVSEUIdOf(NetworkingNode_Id  Station,
                                       UInt16             EVSEId)

            => $"{Station}-{EVSEId}";

        #endregion

        #region EVSEIdOf(Station, EVSEId)

        /// <summary>
        /// The EVSE ID of eMI3 a driver is shown for the given EVSE of a
        /// charging station - "DE*GEF*ECS001*1", of this operator's country
        /// code and party -, or null where the station's name does not make
        /// one: it may hold letters and digits alone.
        /// </summary>
        /// <param name="Station">The charging station, by the name it connects under.</param>
        /// <param name="EVSEId">The EVSE of the station, as OCPP counts them: from 1.</param>
        public EVSE_Id? EVSEIdOf(NetworkingNode_Id  Station,
                                 UInt16             EVSEId)
        {

            var text = $"{CSMS.PartyId.CountryCode}*{CSMS.PartyId.PartyId}*E{Station}*{EVSEId}";

            return eMI3EVSEId.IsMatch(text) && EVSE_Id.TryParse(text, out var evseId)
                       ? evseId
                       : null;

        }

        #endregion

        #region (static) NewConnector(ConnectorId, At)

        /// <summary>
        /// A connector of OCPI for a connector of OCPP: what OCPP does not say
        /// of it, and OCPI asks, is what the charging stations of this bench
        /// are - a socket of type 2, three phases of 230 V and 32 A, 22 kW.
        /// </summary>
        /// <param name="ConnectorId">The connector, as OCPP counts them: from 1.</param>
        /// <param name="At">When it was first heard of.</param>
        public static V.Connector NewConnector(Byte            ConnectorId,
                                               DateTimeOffset  At)

            => new (
                   Connector_Id.Parse(ConnectorId.ToString()),
                   ConnectorType.IEC_62196_T2,
                   ConnectorFormats.SOCKET,
                   PowerTypes.AC_3_PHASE,
                   Volt.  FromV (230),
                   Ampere.FromA (32),
                   Watt.  FromKW(22),
                   Created:      At,
                   LastUpdated:  At
               );

        #endregion

        #region EVSEStatusChanged(Station, EVSEId, ConnectorId, Status)

        /// <summary>
        /// A connector of an EVSE of a charging station stands otherwise now.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Where the station stands at a location of this version, its EVSE is
        /// the location's EVSE "{station}-{evse}". One that is not there yet is
        /// added, with the connector, as is a connector the EVSE does not have
        /// yet - and the whole location is sent to the partners again, as a new
        /// EVSE is more than a status. An EVSE that is there, with its
        /// connector, has its status changed, and only that is sent: a PATCH
        /// of the EVSE, or the message PatchEVSE over a partner's line.
        /// </para>
        /// <para>
        /// The status of an EVSE is that of the connector last heard of: OCPI
        /// has a status per EVSE, OCPP one per connector, and a station of
        /// this bench says the same of every connector of an EVSE. A status
        /// said again is nothing to tell anybody.
        /// </para>
        /// </remarks>
        public override async Task EVSEStatusChanged(NetworkingNode_Id  Station,
                                                     UInt16             EVSEId,
                                                     Byte               ConnectorId,
                                                     StatusType         Status)
        {

            // A station at no location: nothing a partner is shown.
            var locationIds = stations.LocationsOf(Station);

            if (locationIds.Count == 0)
                return;

            var uidText = EVSEUIdOf(Station, EVSEId);

            if (uidText.Length > MaxEVSEUIdLength || !EVSE_UId.TryParse(uidText, out var uid))
            {
                CSMS.Log.Warning($"The EVSE {EVSEId} of '{Station}' cannot be an EVSE of OCPI {Label}: '{uidText}' is no uid of one, which has at most {MaxEVSEUIdLength} characters.", "ocpi", "locations", "station");
                return;
            }

            await evseLock.WaitAsync();

            try
            {

                V.Location? location = null;

                foreach (var locationId in locationIds)
                    if (commonAPI.TryGetLocation(CSMS.PartyId, locationId, out location))
                        break;

                if (location is null)
                    return;

                var now          = CSMS.TimeProvider.GetUtcNow();
                var connectorId  = Connector_Id.Parse(ConnectorId.ToString());

                #region An EVSE not heard of before, or a connector of it

                if (!location.TryGetEVSE(uid, out var evse) ||
                    !evse.TryGetConnector(connectorId, out _))
                {

                    V.EVSE? changed;
                    String  what;

                    if (evse is null)
                    {

                        changed  = new V.EVSE(
                                       uid,
                                       Status,
                                       [ NewConnector(ConnectorId, now) ],
                                       EVSEId:       EVSEIdOf(Station, EVSEId),
                                       Created:      now,
                                       LastUpdated:  now
                                   );

                        what     = $"is new, and {Status}";

                    }
                    else
                    {

                        var lastUpdated  = Later(now, evse.LastUpdated);
                        var builder      = evse.ToBuilder();

                        builder.Connectors.Add(NewConnector(ConnectorId, lastUpdated));
                        builder.Status       = Status;
                        builder.LastUpdated  = lastUpdated;

                        changed  = builder.ToImmutable(out _);
                        what     = $"has the connector '{connectorId}' now, and is {Status}";

                    }

                    if (changed is null)
                        return;

                    var added = await commonAPI.AddOrUpdateEVSE(location, changed);

                    if (!added.IsSuccess)
                    {
                        CSMS.Log.Warning($"The EVSE '{uid}' at '{location.Id}' could not be changed (OCPI {Label}): {added.ErrorResponse ?? "the library did not say why"}", "ocpi", "locations", "station");
                        return;
                    }

                    CSMS.Log.Notice($"The EVSE '{uid}' at '{location.Id}' {what} (OCPI {Label}).", "ocpi", "locations", "station");

                    await PushToPartners(location.Id);

                    return;

                }

                #endregion

                #region An EVSE that stands otherwise now

                if (evse.Status == Status)
                    return;

                var patch = new JObject(
                                new JProperty("status",        Status.ToString()),
                                new JProperty("last_updated",  Later(now, evse.LastUpdated).ToISO8601())
                            );

                var patched = await commonAPI.TryPatchEVSE(location, evse, patch);

                if (!patched.IsSuccess)
                {
                    CSMS.Log.Warning($"The EVSE '{uid}' at '{location.Id}' could not be changed to {Status} (OCPI {Label}): {patched.ErrorResponse ?? "the library did not say why"}", "ocpi", "locations", "station");
                    return;
                }

                CSMS.Log.Notice($"The EVSE '{uid}' at '{location.Id}' is {Status} now (OCPI {Label}).", "ocpi", "locations", "station");

                var locationOf = location.Id;

                await TellThePartners(
                          $"The status of the EVSE '{uid}' at '{locationOf}'",
                          destination => V.LocationMessages.SendPatchEVSE(
                                             CSMS.OCPINetworkingNode.Messaging,
                                             destination,
                                             CSMS.PartyId,
                                             locationOf,
                                             uid,
                                             patch
                                         ),
                          async client => {

                              var response = await client.PatchEVSE(
                                                       CSMS.PartyId.CountryCode,
                                                       CSMS.PartyId.PartyId,
                                                       locationOf,
                                                       uid,
                                                       patch
                                                   );

                              return response.StatusCode == StatusCode.Success
                                         ? null
                                         : $"{response.StatusCode} {response.StatusMessage}".Trim();

                          }
                      );

                #endregion

            }
            finally
            {
                evseLock.Release();
            }

        }

        #endregion

        #region (private static) Later(Now, Before)

        /// <summary>
        /// Now - or, where the clock has not moved on since the last change, a
        /// millisecond after it: the library takes a change only when it is
        /// newer, to the millisecond, than what it has.
        /// </summary>
        private static DateTimeOffset Later(DateTimeOffset  Now,
                                            DateTimeOffset  Before)

            => Now > Before.AddMilliseconds(1)
                   ? Now
                   : Before.AddMilliseconds(1);

        #endregion

        #endregion

        #region The commands of the partners

        #region (static) ResultOf(UnlockStatus)

        /// <summary>
        /// What an EMSP is told of the connector it asked to have unlocked, by
        /// what the charging station answered: Unlocked is ACCEPTED,
        /// UnlockFailed FAILED, and an ongoing transaction or a connector the
        /// station does not know REJECTED.
        /// </summary>
        /// <param name="UnlockStatus">What the station answered the UnlockConnector.</param>
        public static V.CommandResultTypes ResultOf(OCPPv2_1.UnlockStatus UnlockStatus)

            => UnlockStatus switch {
                   OCPPv2_1.UnlockStatus.Unlocked                      => V.CommandResultTypes.ACCEPTED,
                   OCPPv2_1.UnlockStatus.UnlockFailed                  => V.CommandResultTypes.FAILED,
                   OCPPv2_1.UnlockStatus.OngoingAuthorizedTransaction  => V.CommandResultTypes.REJECTED,
                   OCPPv2_1.UnlockStatus.UnknownConnector              => V.CommandResultTypes.REJECTED,
                   _                                                   => V.CommandResultTypes.FAILED
               };

        #endregion

        #region (private) TryFindStation(LocationId, EVSEUId, ConnectorId, out Station, out EVSEId, out Why)

        /// <summary>
        /// The charging station, and its EVSE, behind an EVSE of a location of
        /// this operator - or why there is none.
        /// </summary>
        private Boolean TryFindStation(Location_Id                                   LocationId,
                                       EVSE_UId                                      EVSEUId,
                                       Connector_Id                                  ConnectorId,
                                       [NotNullWhen(true)]  out NetworkingNode_Id?   Station,
                                       out UInt16                                    EVSEId,
                                       [NotNullWhen(false)] out String?              Why)
        {

            Station  = null;
            EVSEId   = 0;
            Why      = null;

            if (!commonAPI.TryGetLocation(CSMS.PartyId, LocationId, out var location))
            {
                Why = $"there is no location '{LocationId}'";
                return false;
            }

            if (!location.TryGetEVSE(EVSEUId, out var evse))
            {
                Why = $"there is no EVSE '{EVSEUId}' at '{LocationId}'";
                return false;
            }

            if (!evse.TryGetConnector(ConnectorId, out _))
            {
                Why = $"the EVSE '{EVSEUId}' has no connector '{ConnectorId}'";
                return false;
            }

            foreach (var station in stations.At(LocationId))
            {

                var prefix = $"{station}-";
                var uid    = EVSEUId.ToString();

                if (uid.StartsWith(prefix, StringComparison.Ordinal) &&
                    UInt16.TryParse(uid[prefix.Length..], out var evseId) &&
                    EVSEUIdOf(station, evseId) == uid)
                {
                    Station  = station;
                    EVSEId   = evseId;
                    return true;
                }

            }

            Why = $"the EVSE '{EVSEUId}' is of no charging station that stands at '{LocationId}'";
            return false;

        }

        #endregion

        #region UnlockConnector(From, Command)

        /// <summary>
        /// A connector a roaming partner asks to have unlocked - UNLOCK_CONNECTOR
        /// -, sent on to the charging station it is of as an UnlockConnector of
        /// OCPP 2.1, and what the station answered turned into the result of
        /// the command.
        /// </summary>
        /// <remarks>
        /// An EVSE or a connector this operator does not have, or one of no
        /// station, is REJECTED without asking anybody; a station that does
        /// not answer in time is TIMEOUT, and one that cannot be asked at all
        /// FAILED.
        /// </remarks>
        /// <param name="From">The roaming partner that asks.</param>
        /// <param name="Command">The command.</param>
        public async Task<V.CommandResult> UnlockConnector(RemoteParty_Id            From,
                                                           V.UnlockConnectorCommand  Command)
        {

            V.CommandResultTypes  result;
            String                how;

            if (!Byte.TryParse(Command.ConnectorId.ToString(), out var connector) || connector == 0)
            {
                result  = V.CommandResultTypes.REJECTED;
                how     = $"'{Command.ConnectorId}' is no connector of a charging station of this operator";
            }

            else if (!TryFindStation(Command.LocationId, Command.EVSEUId, Command.ConnectorId, out var station, out var evseId, out var why))
            {
                result  = V.CommandResultTypes.REJECTED;
                how     = why;
            }

            else
            {

                var (status, failure, timedOut, answer) = await CSMS.UnlockConnectorAsync(station.Value, evseId, connector);

                if (status is OCPPv2_1.UnlockStatus unlockStatus)
                {
                    // A station of OCPP 1.6 may say that it cannot unlock at
                    // all, which OCPP 2.1 has no word for.
                    result  = answer == "NotSupported"
                                  ? V.CommandResultTypes.NOT_SUPPORTED
                                  : ResultOf(unlockStatus);
                    how     = $"the station '{station}' answered {answer ?? unlockStatus.ToString()}";
                }
                else
                {
                    result  = timedOut ? V.CommandResultTypes.TIMEOUT : V.CommandResultTypes.FAILED;
                    how     = $"the station '{station}' could not be asked: {failure}";
                }

            }

            CSMS.Log.Log(
                result == V.CommandResultTypes.ACCEPTED ? LogLevel.Notice : LogLevel.Warning,
                $"The roaming partner '{From}' asked to unlock the connector '{Command.ConnectorId}' of the EVSE '{Command.EVSEUId}' at '{Command.LocationId}' (OCPI {Label}), and is told {result}: {how}.",
                "ocpi", "commands", "partner"
            );

            return new V.CommandResult(result, DisplayTexts.Create(how));

        }

        #endregion

        #region (override) AnswerOverTheLine(Messaging)

        /// <summary>
        /// What the EMSPs ask over their lines, answered as over HTTP: the
        /// locations and tariffs of this operator, the sessions and charge detail
        /// records of their tokens, their tokens themselves, and their commands -
        /// UnlockConnector by <see cref="UnlockConnector"/>, whose result is sent
        /// back over the line, and every other one as not supported.
        /// </summary>
        /// <param name="Messaging">OCPI as messages over the lines of this CSMS.</param>
        public override void AnswerOverTheLine(OCPIMessaging Messaging)

            => cpoAPI.AnswerOverTheLine(Messaging);

        #endregion

        #endregion

        #region (private) Partners()

        /// <summary>
        /// Everybody what this operator publishes is sent to: the roaming
        /// partners of the library, and the EMSPs written down as connections
        /// of this version - the party, the name the log calls it by, and the
        /// partner of the library, where it is one.
        /// </summary>
        private IEnumerable<(Party_Idv3 Party, String Name, V.RemoteParty? Remote)> Partners()
        {

            var seen = new HashSet<Party_Idv3>();

            foreach (var remote in commonAPI.RemoteParties.ToArray())
            {

                var party = Party_Idv3.From(remote.Id.CountryCode, remote.Id.PartyId);

                seen.Add(party);

                yield return (party, remote.Id.ToString(), remote);

            }

            foreach (var party in CSMS.OCPIPartnersOnLines(Label))
                if (seen.Add(party))
                    yield return (party, party.ToString(Role.EMSP), null);

        }

        #endregion

        #region (private) TellThePartners(What, OverTheLine, OverHTTP)

        /// <summary>
        /// Send something to every partner there is a way to: over its line of
        /// OCPI, where it is connected so, and over HTTP otherwise - and say in
        /// the log how each took it.
        /// </summary>
        /// <param name="What">What is sent, as the log names it: "The location 'LOC1'".</param>
        /// <param name="OverTheLine">Send it over a line, to the given name.</param>
        /// <param name="OverHTTP">Send it with the given client; why the partner did not take it, or null where it did.</param>
        private async Task TellThePartners(String                                              What,
                                           Func<NetworkingNode_Id, Task<OCPIMessageResult>>    OverTheLine,
                                           Func<VHTTP.CPO2EMSP_HTTPClient, Task<String?>>      OverHTTP)
        {

            foreach (var (party, name, remote) in Partners().ToArray())
            {

                var over = "HTTP";

                try
                {

                    String? refused;

                    if (CSMS.OCPILineTo(party, Label) is (var destination, var line))
                    {

                        over     = line.Subprotocol ?? $"its line of OCPI {Label}";

                        var result = await OverTheLine(destination);

                        refused  = result.IsAnswer
                                       ? null
                                       : $"{result.ErrorCode} {result.Description}".Trim();

                    }

                    // No token and no versions URL of theirs yet: nowhere to send it.
                    else if (remote is not null && cpoAPI.GetEMSPClient(remote) is { } client)
                        refused  = await OverHTTP(client);

                    else
                        continue;

                    if (refused is null)
                        CSMS.Log.Info   ($"{What} was sent to '{name}' over {over} on OCPI {Label}.", "ocpi", "locations", "partner");
                    else
                        CSMS.Log.Warning($"{What} was not taken by '{name}' over {over} on OCPI {Label}: {refused}", "ocpi", "locations", "partner");

                }
                catch (Exception e)
                {
                    CSMS.Log.Warning($"{What} could not be sent to '{name}' over {over} on OCPI {Label}: {e.Message}", "ocpi", "locations", "partner");
                }

            }

        }

        #endregion

        #region (private) PushToPartners(Id) / PushAllLocations()

        /// <summary>
        /// Send a location of this operator to every roaming partner there is
        /// a way to: an EMSP has to know a place before its drivers can find
        /// it, or charge there.
        /// </summary>
        /// <remarks>
        /// Locations were published here, and no partner ever heard of them:
        /// the library has the PUT of the OCPI locations module for an EMSP,
        /// and nothing called it. A partner that cannot be reached, or
        /// declines the location, is said in the log and does not undo what
        /// was done here: it is sent everything again when it is registered
        /// with. A location taken away here is not taken back from a partner,
        /// because OCPI has no way to: it would have to be marked as removed.
        ///
        /// Over the partner's line of OCPI, where it is connected so - the
        /// message PutLocation -, and over HTTP otherwise; an EMSP that is
        /// connected so and no partner of the library is sent it as well.
        /// With its EVSEs, as the charging stations there said they stand.
        /// </remarks>
        private async Task PushToPartners(Location_Id Id)
        {

            if (!commonAPI.TryGetLocation(CSMS.PartyId, Id, out var location))
                return;

            await TellThePartners(
                      $"The location '{Id}'",
                      destination => V.LocationMessages.SendPutLocation(
                                         CSMS.OCPINetworkingNode.Messaging,
                                         destination,
                                         location
                                     ),
                      async client => {

                          var response = await client.PutLocation(location);

                          return response.StatusCode == StatusCode.Success
                                     ? null
                                     : $"{response.StatusCode} {response.StatusMessage}".Trim();

                      }
                  );

        }

        /// <summary>
        /// Send every location of this operator to its roaming partners: after
        /// a registration, which is when a partner first can be told.
        /// </summary>
        private async Task PushAllLocations()
        {
            foreach (var id in commonAPI.GetLocations(CSMS.PartyId).Select(location => location.Id).ToArray())
                await PushToPartners(id);
        }

        #endregion

        #region What the partners sent

        public override IEnumerable<JObject> Tokens

            => commonAPI.GetTokenStatus().
                         Select(tokenStatus => WithVersion(
                                                   tokenStatus.Token.ToJSON(),
                                                   new JProperty("status", tokenStatus.Status.ToString())
                                               ));

        #endregion

        #region AskThePartner(CountryCode, PartyId, UID, Timeout, CancellationToken)

        public override async Task<RealTimeAnswer> AskThePartner(CountryCode        CountryCode,
                                                                 Party_Id           PartyId,
                                                                 String             UID,
                                                                 TimeSpan           Timeout,
                                                                 CancellationToken  CancellationToken)
        {

            if (!Token_Id.TryParse(UID, out var tokenId))
                return new RealTimeAnswer(null, "the card's UID is no OCPI token identification");

            var emsp = Party_Idv3.From(CountryCode, PartyId);

            // Over its line, where the EMSP is connected over a WebSocket or SSH:
            // the message AuthorizeToken, in the data format the line speaks.
            if (CSMS.OCPILineTo(emsp, Label) is (var destination, var line))
            {

                try
                {

                    var result = await V.TokenAuthorizationMessages.SendAuthorizeToken(
                                           CSMS.OCPINetworkingNode.Messaging,
                                           destination,
                                           tokenId,
                                           TokenType.RFID,
                                           From:               CSMS.PartyId,
                                           To:                 emsp,
                                           RequestTimeout:     Timeout,
                                           CancellationToken:  CancellationToken
                                       );

                    return result.IsAnswer && result.Data is V.AuthorizationInfo answered
                               ? new RealTimeAnswer(answered.Allowed.ToString(), null, line.Subprotocol)
                               : new RealTimeAnswer(null, $"{result.ErrorCode} {result.Description}".Trim(), line.Subprotocol);

                }
                catch (Exception e)
                {
                    return new RealTimeAnswer(null, e.Message, line.Subprotocol);
                }

            }

            var client = cpoAPI.GetEMSPClient(CountryCode, PartyId);

            // No token and no versions URL of theirs: nowhere to ask.
            if (client is null)
                return new RealTimeAnswer(null, $"there is no way to reach {CountryCode}*{PartyId} on OCPI {Label}");

            try
            {

                var response = await client.PostToken(
                                         tokenId,
                                         TokenType.RFID,
                                         From:               CSMS.PartyId,
                                         To:                 Party_Idv3.From(CountryCode, PartyId),
                                         RequestTimeout:     Timeout,
                                         CancellationToken:  CancellationToken
                                     );

                return response.StatusCode == StatusCode.Success && response.Data is V.AuthorizationInfo info
                           ? new RealTimeAnswer(info.Allowed.ToString(), null, "HTTP")
                           : new RealTimeAnswer(null, $"{response.StatusCode} {response.StatusMessage}".Trim(), "HTTP");

            }
            catch (Exception e)
            {
                return new RealTimeAnswer(null, e.Message, "HTTP");
            }

        }

        #endregion

        #region The charge detail records of the charging tickets

        #region (static) EMSPPartyOf(EMSP)

        /// <summary>
        /// The party of an EMSP as a charging station names it: "DE*GDF", or
        /// "DE-GDF" - or null where it is neither.
        /// </summary>
        public static Party_Idv3? EMSPPartyOf(String? EMSP)
        {

            var parts = (EMSP ?? "").Split('*', '-');

            return parts.Length == 2                              &&
                   CountryCode.TryParse(parts[0], out var country) &&
                   Party_Id.   TryParse(parts[1], out var party)
                       ? Party_Idv3.From(country, party)
                       : null;

        }

        #endregion

        #region (static) TicketCDRIdOf(Use)

        /// <summary>
        /// The id of the charge detail record of a use of a ticket: "TKT" and
        /// the first 32 hexadecimal characters of the SHA-256 of its station
        /// and transaction - the same however often it is made, and within
        /// the 39 characters OCPI allows.
        /// </summary>
        public static String TicketCDRIdOf(TicketUse Use)

            => "TKT" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Use.Key)))[..32];

        #endregion

        #region TicketCDR(Use, TicketId, out CDR, out Why)

        /// <summary>
        /// The charge detail record of a transaction started with a charging
        /// ticket, as OCPI 2.3.0 writes it - white paper "Charging Tickets"
        /// 0.4, section 10.9: its token of the type APP_USER, uid and
        /// contract_id the full id of the ticket, of the EMSP that issued it.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Where the transaction was: the location its station stands at, the
        /// EVSE "{station}-{evse}" there and its connector, as the station
        /// made them by saying how they stand (see EVSEStatusChanged). A
        /// station at no location, or an EVSE without an EVSE ID of eMI3, is
        /// no place a charge detail record can name.
        /// </para>
        /// <para>
        /// What it cost: by the tariff the connector names, valid when it
        /// started, settled as a charge paid for on the payment page is - and
        /// nothing, said in its remark, where the connector names none. The
        /// station checked the ticket by itself: its auth_method is WHITELIST.
        /// </para>
        /// </remarks>
        /// <param name="Use">The use of the ticket, its transaction ended.</param>
        /// <param name="TicketId">The full id of the ticket.</param>
        /// <param name="CDR">The charge detail record, as OCPI writes it.</param>
        /// <param name="Why">Why there is none.</param>
        public Boolean TicketCDR(TicketUse                                Use,
                                 String                                   TicketId,
                                 [NotNullWhen(true)]  out JObject?        CDR,
                                 [NotNullWhen(false)] out String?         Why)
        {

            CDR = null;

            if (Use.Ended is not DateTimeOffset end)
            {
                Why = "it has not ended";
                return false;
            }

            if (EMSPPartyOf(Use.EMSP) is not Party_Idv3 emsp)
            {
                Why = Use.EMSP is null
                          ? "no station named the EMSP that issued the ticket"
                          : $"'{Use.EMSP}' is no EMSP of OCPI";
                return false;
            }

            if (Use.EVSEId is not UInt16 evseId)
            {
                Why = "the station did not name the EVSE";
                return false;
            }

            if (!NetworkingNode_Id.TryParse(Use.Station, out var station))
            {
                Why = $"'{Use.Station}' is no name of a charging station";
                return false;
            }

            V.Location? location = null;

            foreach (var locationId in stations.LocationsOf(station))
                if (commonAPI.TryGetLocation(CSMS.PartyId, locationId, out location))
                    break;

            if (location is null)
            {
                Why = $"the station '{Use.Station}' stands at no location of OCPI {Label}";
                return false;
            }

            if (!EVSE_UId.TryParse(EVSEUIdOf(station, evseId), out var uid) ||
                !location.TryGetEVSE(uid, out var evse))
            {
                Why = $"the location '{location.Id}' has no EVSE '{EVSEUIdOf(station, evseId)}': the station never said how it stands";
                return false;
            }

            if (evse.EVSEId is not EVSE_Id evseIdOfeMI3)
            {
                Why = $"the EVSE '{uid}' has no EVSE ID of eMI3, which a charge detail record names";
                return false;
            }

            var connector = evse.TryGetConnector(Connector_Id.Parse((Use.ConnectorId ?? 1).ToString()), out var named)
                                ? named
                                : evse.Connectors.FirstOrDefault();

            if (connector is null)
            {
                Why = $"the EVSE '{uid}' has no connector";
                return false;
            }

            if (!Token_Id.   TryParse(TicketId, out var tokenId) ||
                !Contract_Id.TryParse(TicketId, out var contractId))
            {
                Why = $"'{TicketIds.Masked(TicketId)}' is no token of OCPI";
                return false;
            }

            var start     = Use.Started;
            var now       = CSMS.TimeProvider.GetUtcNow();
            var energyWh  = Use.EnergyWh;

            if (end < start)
                end = start;

            #region What it cost

            var tariff    = TariffOfTheConnector(connector, start);

            // Each tariff the CSMS gave it while it ran, from when it held: a
            // charging period of its own (ChangeTransactionTariff).
            var tariffs   = new List<(DateTimeOffset From, V.Tariff Tariff)>();

            if (tariff is not null)
            {
                tariffs.Add((start, tariff));
                foreach (var change in Use.TariffChanges)
                    if (change.From is DateTimeOffset from && change.Parsed is V.Tariff changed)
                        tariffs.Add((from, changed));
            }

            V.Price   totalCost;
            Currency  currency;
            String?   remark   = null;
            var       periods  = new List<V.ChargingPeriod>();

            if (tariff is not null)
            {

                var timeZone    = TimeZoneInfo.TryFindSystemTimeZoneById(location.TimeZone ?? "", out var zone) ? zone : TimeZoneInfo.Local;
                var samples     = Use.Samples.Count > 0 ? Use.Samples : [ new ChargeSample(start, 0, null), new ChargeSample(end, energyWh, null) ];

                // What its meter signed, where its document verified: the
                // readings a change of the tariff is cut at.
                var signed      = Use.SignedMeterData is String document
                                      ? CSMS.SignedReadingsOf(document, Use.MeterPublicKey)
                                      : [];

                var settlement  = WebPaymentSettlement.Settle(tariffs, timeZone, start, end, samples.Concat(signed));

                // A charging period for each tariff, from the reading at its
                // change, in the order they held: the tariff it started under
                // first, the others by when they held - as settled.
                var ordered     = tariffs.Take(1).Concat(tariffs.Skip(1).OrderBy(entry => entry.From)).ToArray();

                var settled     = settlement.Tariffs ?? [];

                for (var i = 0; i < settled.Count && i < ordered.Length; i++)
                    periods.Add(V.ChargingPeriod.Create(
                                    settled[i].From,
                                    [
                                        CDRDimension.ENERGY(WattHour.FromWh(settled[i].EnergyWh)),
                                        CDRDimension.Create(CDRDimensionType.TIME, Math.Round((Decimal) settled[i].Duration.TotalHours, 4))
                                    ],
                                    ordered[i].Tariff.Id
                                ));

                if (settlement.BillingErrors.Count > 0)
                    remark      = "A change of the tariff without a reading the meter signed at it: billed at the lower price.";

                totalCost       = new V.Price(
                                      settlement.Net,
                                      settlement.VAT > 0
                                          ? [ new V.TaxAmount(Tax_Id.Parse("VAT"), settlement.VAT) ]
                                          : null
                                  );

                currency        = tariff.Currency;

            }
            else
            {
                totalCost       = new V.Price(0);
                currency        = Currency.EUR;
                remark          = "The connector names no tariff of this operator.";
            }

            #endregion

            var cdr = new V.CDR(

                          CountryCode:       CSMS.PartyId.CountryCode,
                          PartyId:           CSMS.PartyId.PartyId,
                          Id:                CDR_Id.Parse(TicketCDRIdOf(Use)),
                          Start:             start,
                          End:               end,
                          CDRToken:          new V.CDRToken(
                                                 emsp.CountryCode,
                                                 emsp.PartyId,
                                                 tokenId,
                                                 TokenType.APP_USER,
                                                 contractId
                                             ),
                          AuthMethod:        V.AuthMethod.WHITELIST,
                          Location:          new V.CDRLocation(
                                                 location.Id,
                                                 location.Address,
                                                 location.City,
                                                 location.Country,
                                                 location.Coordinates,
                                                 uid,
                                                 evseIdOfeMI3,
                                                 connector.Id,
                                                 connector.Standard,
                                                 connector.Format,
                                                 connector.PowerType,
                                                 Name:        location.Name,
                                                 PostalCode:  location.PostalCode,
                                                 State:       location.State
                                             ),
                          Currency:          currency,
                          ChargingPeriods:   periods.Count > 0
                                                 ? periods
                                                 : [
                                                       V.ChargingPeriod.Create(
                                                           start,
                                                           [
                                                               CDRDimension.ENERGY(WattHour.FromWh(energyWh)),
                                                               CDRDimension.Create(CDRDimensionType.TIME, Math.Round((Decimal) (end - start).TotalHours, 4))
                                                           ],
                                                           tariff?.Id
                                                       )
                                                   ],
                          TotalCosts:        totalCost,
                          TotalEnergy:       WattHour.FromWh(energyWh),
                          TotalTime:         end - start,

                          Tariffs:           tariffs.Count > 0
                                                 ? tariffs.Select(entry => entry.Tariff).DistinctBy(DefaultTariff.IdOf).ToArray()
                                                 : null,
                          Remark:            remark,

                          Created:           now,
                          LastUpdated:       now

                      );

            CDR  = cdr.ToJSON();
            Why  = null;

            return true;

        }

        #endregion

        #region (internal) TariffOfTheConnector(Connector, At) / TicketTariffAt(Use, At)

        /// <summary>
        /// The tariff a connector names that holds at the given moment and
        /// prices something: the first of them.
        /// </summary>
        internal V.Tariff? TariffOfTheConnector(V.Connector     Connector,
                                                DateTimeOffset  At)
        {

            foreach (var tariffId in Connector.TariffIds)
                if (commonAPI.TryGetTariff(CSMS.PartyId, tariffId, out var candidate) &&
                    (!candidate.Start.HasValue || candidate.Start.Value <= At) &&
                    (!candidate.End.  HasValue || candidate.End.  Value >  At) &&
                    candidate.TariffElements.Any())
                {
                    return candidate;
                }

            return null;

        }

        /// <summary>
        /// The tariff the connector of a use of a ticket names at the given
        /// moment, and the time zone of its location: what it was charged by
        /// at its start - or would be now. No tariff where the station stands
        /// at no location, or the EVSE or connector is not known there.
        /// </summary>
        internal (V.Tariff? Tariff, TimeZoneInfo TimeZone) TicketTariffAt(TicketUse       Use,
                                                                          DateTimeOffset  At)
        {

            if (Use.EVSEId is not UInt16 evseId ||
                !NetworkingNode_Id.TryParse(Use.Station, out var station))
                return (null, TimeZoneInfo.Utc);

            foreach (var locationId in stations.LocationsOf(station))
                if (commonAPI.TryGetLocation(CSMS.PartyId, locationId, out var location))
                {

                    var timeZone = TimeZoneInfo.TryFindSystemTimeZoneById(location.TimeZone ?? "", out var zone) ? zone : TimeZoneInfo.Local;

                    if (!EVSE_UId.TryParse(EVSEUIdOf(station, evseId), out var uid) ||
                        !location.TryGetEVSE(uid, out var evse))
                        return (null, timeZone);

                    var connector = evse.TryGetConnector(Connector_Id.Parse((Use.ConnectorId ?? 1).ToString()), out var named)
                                        ? named
                                        : evse.Connectors.FirstOrDefault();

                    return (connector is null ? null : TariffOfTheConnector(connector, At), timeZone);

                }

            return (null, TimeZoneInfo.Utc);

        }

        #endregion

        #region SendCDR(CDR, EMSP)

        /// <summary>
        /// Keep a charge detail record with the others of this operator, and
        /// POST it to the cdrs module of the EMSP it is for: why it was not
        /// taken, or null where it was.
        /// </summary>
        /// <remarks>
        /// Kept as the library keeps those of a CPO, under the party of its
        /// token: the EMSP it is for is given it when it asks for its own.
        /// Kept once - it is sent again as it was made. POSTed over HTTP
        /// alone: the messages of OCPI over a line carry no charge detail
        /// records.
        /// </remarks>
        /// <param name="CDR">The charge detail record, as OCPI writes it.</param>
        /// <param name="EMSP">The EMSP: "DE*GDF".</param>
        public async Task<String?> SendCDR(JObject  CDR,
                                           String   EMSP)
        {

            if (!V.CDR.TryParse(CDR, out var cdr, out var problem))
                return $"the charge detail record cannot be read: {problem}";

            if (EMSPPartyOf(EMSP) is not Party_Idv3 emsp)
                return $"'{EMSP}' is no EMSP of OCPI";

            var kept = await commonAPI.AddCDRIfNotExists(cdr);

            if (!kept.IsSuccess)
                CSMS.Log.Warning($"The charge detail record '{cdr.Id}' for {EMSP} is not kept with the others of this operator: {kept.ErrorResponse ?? "the library did not say why"}", "cdrs", "ocpi");

            var client = cpoAPI.GetEMSPClient(emsp.CountryCode, emsp.PartyId);

            if (client is null)
                return CSMS.OCPILineTo(emsp, Label) is not null
                           ? $"{EMSP} is connected over its line of OCPI {Label} alone, which carries no charge detail records, and has handed out no versions URL and token to POST them to"
                           : $"there is no way to reach {EMSP} on OCPI {Label}: it is no roaming partner of this operator, or has handed out no versions URL and token";

            try
            {

                var response = await client.PostCDR(
                                         cdr,
                                         From:  CSMS.PartyId,
                                         To:    emsp
                                     );

                return response.StatusCode == StatusCode.Success
                           ? null
                           : $"{response.StatusCode} {response.StatusMessage}".Trim();

            }
            catch (Exception e)
            {
                return e.Message;
            }

        }

        #endregion

        #region TicketUsedTwiceReport(Twice, out Target, out Authorization, out Report, out Why)

        /// <summary>
        /// Where a ticket started on twice is told to the EMSP that issued it,
        /// and what it is told: POST {its base}/api/v1/tickets/doubleUses on
        /// its own HTTP API, beside OCPI (see <see cref="TicketReportURLOf"/>),
        /// authorized by the token of OCPI it handed this operator, encoded as
        /// for OCPI.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The ticket, as the uses of the full id name it, the EMSP, and each
        /// use: this operator, the location and the EVSE of OCPI where the
        /// station stands at one, the station and the transaction, when it
        /// started, the first 20 characters a station of OCPP 1.6 named the
        /// ticket by, and the evidence the station kept - the ticket and the
        /// start request.
        /// </para>
        /// <para>
        /// The EMSP answers 200 where it took it, 401 for no token or one it
        /// does not know, 400 for a report it cannot read, and 404 for a
        /// ticket it did not issue.
        /// </para>
        /// </remarks>
        /// <param name="Twice">The ticket started on twice.</param>
        /// <param name="Target">Where it is POSTed.</param>
        /// <param name="Authorization">The value of the Authorization header.</param>
        /// <param name="Report">What is POSTed.</param>
        /// <param name="Why">Why it cannot be.</param>
        public Boolean TicketUsedTwiceReport(TicketUsedTwice                   Twice,
                                             [NotNullWhen(true)]  out Uri?      Target,
                                             [NotNullWhen(true)]  out String?   Authorization,
                                             [NotNullWhen(true)]  out JObject?  Report,
                                             [NotNullWhen(false)] out String?   Why)
        {

            Target         = null;
            Authorization  = null;
            Report         = null;

            if (EMSPPartyOf(Twice.EMSP) is not Party_Idv3 emsp)
            {
                Why = Twice.EMSP is null
                          ? "no station named the EMSP that issued the ticket"
                          : $"'{Twice.EMSP}' is no EMSP of OCPI";
                return false;
            }

            var access = commonAPI.RemoteParties.
                             Where       (remote => remote.Roles.Any(role => role.Role == Role.EMSP && role.PartyId.Equals(emsp))).
                             SelectMany  (remote => remote.RemoteAccessInfos).
                             FirstOrDefault(info => info.VersionsURL is not null && info.AccessToken is not null);

            if (access is null ||
                TicketReportURLOf(access.VersionsURL!.Value.ToString()) is not Uri target)
            {
                Why = CSMS.OCPILineTo(emsp, Label) is not null
                          ? $"{Twice.EMSP} is connected over its line of OCPI {Label} alone, and has handed out no versions URL and token to tell it at"
                          : $"there is no way to reach {Twice.EMSP} on OCPI {Label}: it is no roaming partner of this operator, or has handed out no versions URL and token";
                return false;
            }

            var token      = access.AccessToken!.Value.ToString();

            Target         = target;
            Authorization  = "Token " + ((access.AccessTokenIsBase64Encoded ?? true) ? token.ToBase64() : token);
            Report         = new JObject(
                                 new JProperty("ticketId",  Twice.TicketId),
                                 new JProperty("emsp",      Twice.EMSP),
                                 new JProperty("uses",      new JArray(Twice.Uses.Select(UseInATicketReport)))
                             );
            Why            = null;

            return true;

        }

        /// <summary>
        /// Where an EMSP is told of a ticket started on twice, by its versions
        /// URL: {its base}/api/v1/tickets/doubleUses - the base its versions
        /// URL without the "/ext/versions" it ends in, which keeps a path a
        /// reverse proxy puts it behind, and otherwise the scheme, host and
        /// port of it. Null for no absolute URL of HTTP.
        /// </summary>
        /// <param name="VersionsURL">The versions URL of OCPI the EMSP handed out.</param>
        public static Uri? TicketReportURLOf(String VersionsURL)

            => TicketAPIURLOf(VersionsURL, "doubleUses");

        /// <summary>
        /// Where a route of the tickets is on the own HTTP API of an EMSP, by
        /// its versions URL: {its base}/api/v1/tickets/{route}, the base as
        /// for <see cref="TicketReportURLOf"/>. Null for no absolute URL of
        /// HTTP.
        /// </summary>
        /// <param name="VersionsURL">The versions URL of OCPI the EMSP handed out.</param>
        /// <param name="Route">The route below /api/v1/tickets: "doubleUses", "issuers" or "status".</param>
        public static Uri? TicketAPIURLOf(String VersionsURL,
                                          String Route)
        {

            if (!Uri.TryCreate(VersionsURL, UriKind.Absolute, out var versions) ||
                versions.Scheme is not ("http" or "https"))
            {
                return null;
            }

            var path = versions.AbsolutePath.TrimEnd('/');

            var basePath = path.EndsWith("/ext/versions", StringComparison.Ordinal)
                               ? path[..^"/ext/versions".Length]
                               : "";

            return new Uri($"{versions.Scheme}://{versions.Authority}{basePath}/api/v1/tickets/{Route}");

        }

        /// <summary>
        /// The EMSPs among the roaming partners of this operator that its
        /// stations are given the ticket issuers and the status list of (white
        /// paper "Charging Tickets", sections 10.2 and 10.11): each that handed
        /// out a versions URL and is not banned - once, as its party of OCPI -,
        /// with where it gives them, on its own HTTP API beside OCPI.
        /// </summary>
        public IReadOnlyList<(Party_Idv3 EMSP, Uri Issuers, Uri Status)> TicketKeySources()
        {

            var sources = new List<(Party_Idv3 EMSP, Uri Issuers, Uri Status)>();

            foreach (var remote in commonAPI.RemoteParties)
                foreach (var role in remote.Roles.Where(role => role.Role == Role.EMSP))
                {

                    if (sources.Any(source => source.EMSP.Equals(role.PartyId)))
                        continue;

                    var access = remote.RemoteAccessInfos.FirstOrDefault(info => info.VersionsURL is not null &&
                                                                                 info.Status != RemoteAccessStatus.BANNED);

                    if (access is not null                                                         &&
                        TicketAPIURLOf(access.VersionsURL!.Value.ToString(), "issuers") is Uri issuers &&
                        TicketAPIURLOf(access.VersionsURL!.Value.ToString(), "status")  is Uri status)
                    {
                        sources.Add((role.PartyId, issuers, status));
                    }

                }

            return sources;

        }

        /// <summary>
        /// A use of a ticket, as a report of it started on twice names it.
        /// </summary>
        private JObject UseInATicketReport(TicketUse Use)
        {

            var json = new JObject(
                           new JProperty("countryCode",  CSMS.PartyId.CountryCode.ToString()),
                           new JProperty("partyId",      CSMS.PartyId.PartyId.    ToString())
                       );

            if (NetworkingNode_Id.TryParse(Use.Station, out var station))
                foreach (var locationId in stations.LocationsOf(station))
                    if (commonAPI.TryGetLocation(CSMS.PartyId, locationId, out var location))
                    {

                        json.Add("locationId", location.Id.ToString());

                        if (Use.EVSEId is UInt16 evseId                                     &&
                            EVSE_UId.TryParse(EVSEUIdOf(station, evseId), out var uid) &&
                            location.TryGetEVSE(uid, out _))
                        {
                            json.Add("evseUId", uid.ToString());
                        }

                        break;

                    }

            json.Add("stationId",      Use.Station);
            json.Add("transactionId",  Use.TransactionId);
            json.Add("start",          Use.Started.ToString("o"));

            if (!Use.HasFullId)
                json.Add("idTagShort", Use.IdToken);

            if (Use.Evidence is not null)
                json.Add("evidence", Use.Evidence.DeepClone());

            return json;

        }

        #endregion

        #endregion

        #region Modules

        protected override IEnumerable<String> Modules
            => [ "locations", "tariffs", "sessions", "cdrs", "tokens", "commands" ];

        #endregion

    }

}
