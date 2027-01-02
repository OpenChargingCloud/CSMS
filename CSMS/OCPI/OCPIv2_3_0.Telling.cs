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

using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.OCPI.Node;
using cloud.charging.open.protocols.OCPI.Transport;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using V      = cloud.charging.open.protocols.OCPIv2_3_0;
using VHTTP  = cloud.charging.open.protocols.OCPIv2_3_0.CPO.HTTP;

#endregion

namespace cloud.charging.open.CSMS.OCPI
{

    /// <summary>
    /// What this charge point operator tells its roaming partners on its own:
    /// its locations and how their EVSEs stand, its tariffs, and the sessions of
    /// their tokens. Its charge detail records are sent by
    /// <see cref="SendCDR"/>.
    /// </summary>
    /// <remarks>
    /// Over the partner's line of OCPI, a WebSocket or SSH, where it is connected
    /// so, and over HTTP otherwise.
    /// </remarks>
    public sealed partial class OCPIv2_3_0
    {

        #region (private record) Telling

        /// <summary>
        /// Something the partners are told.
        /// </summary>
        /// <param name="Module">The module of OCPI it is of, which the log is tagged with.</param>
        /// <param name="What">What it is, as the log names it: "The location 'LOC1'".</param>
        /// <param name="Object">What it is remembered by, once a partner took it: "location LOC1" - or null, where it is a part of an object alone.</param>
        /// <param name="LastUpdated">When the object changed last.</param>
        /// <param name="OverTheLine">Send it over a line, to the given name.</param>
        /// <param name="OverHTTP">Send it with the given client; why the partner did not take it, or null where it did.</param>
        private sealed record Telling(String                                            Module,
                                      String                                            What,
                                      String?                                           Object,
                                      DateTimeOffset                                    LastUpdated,
                                      Func<NetworkingNode_Id, Task<OCPIMessageResult>>  OverTheLine,
                                      Func<VHTTP.CPO2EMSP_HTTPClient, Task<String?>>    OverHTTP);

        #endregion

        #region Data

        private readonly OCPICatchUp                                     catchUp;

        /// <summary>
        /// The tariffs that are no more, and since when: a partner that had no
        /// line then is told once it has. Known until this CSMS ends.
        /// </summary>
        private readonly ConcurrentDictionary<Tariff_Id, DateTimeOffset>  goneTariffs    = new ();

        /// <summary>
        /// One change of a tariff or session told at a time: what is told last is
        /// how it stands.
        /// </summary>
        private readonly SemaphoreSlim                                   tellingLock    = new (1, 1);

        #endregion


        #region (private) The location, the tariff, the session to tell

        private Telling TheLocation(V.Location Location)

            => new ("locations",
                    $"The location '{Location.Id}'",
                    $"location {Location.Id}",

                    // A change of an EVSE or a connector is one of the location.
                    Location.EVSEs.
                             SelectMany(evse => evse.Connectors.Select(connector => connector.LastUpdated).Append(evse.LastUpdated)).
                             Append    (Location.LastUpdated).
                             Max       (),

                    destination => V.LocationMessages.SendPutLocation(
                                       CSMS.OCPINetworkingNode.Messaging,
                                       destination,
                                       Location
                                   ),

                    async client => WhyNot(await client.PutLocation(Location)));


        private Telling TheTariff(V.Tariff Tariff)

            => new ("tariffs",
                    $"The tariff '{Tariff.Id}'",
                    $"tariff {Tariff.Id}",
                    Tariff.LastUpdated,

                    destination => V.TariffMessages.SendPutTariff(
                                       CSMS.OCPINetworkingNode.Messaging,
                                       destination,
                                       Tariff
                                   ),

                    async client => WhyNot(await client.PutTariff(Tariff)));


        private Telling NoTariff(Tariff_Id       TariffId,
                                 DateTimeOffset  Since)

            => new ("tariffs",
                    $"That the tariff '{TariffId}' is no more",
                    $"no tariff {TariffId}",
                    Since,

                    destination => V.TariffMessages.SendDeleteTariff(
                                       CSMS.OCPINetworkingNode.Messaging,
                                       destination,
                                       CSMS.PartyId,
                                       TariffId
                                   ),

                    async client => WhyNot(await client.DeleteTariff(
                                                     CSMS.PartyId.CountryCode,
                                                     CSMS.PartyId.PartyId,
                                                     TariffId
                                                 )));


        private Telling TheSession(V.Session Session)

            => new ("sessions",
                    $"The session '{Session.Id}'",
                    $"session {Session.Id}",
                    Session.LastUpdated,

                    destination => V.SessionMessages.SendPutSession(
                                       CSMS.OCPINetworkingNode.Messaging,
                                       destination,
                                       Session
                                   ),

                    async client => WhyNot(await client.PutSession(Session)));


        /// <summary>
        /// Why a partner did not take something over HTTP, or null where it did.
        /// </summary>
        private static String? WhyNot(V.OCPIResponse Response)

            => Response.StatusCode == StatusCode.Success
                   ? null
                   : $"{Response.StatusCode} {Response.StatusMessage}".Trim();

        /// <summary>
        /// The EMSP a session is of: that of its token.
        /// </summary>
        private static Party_Idv3 EMSPOf(V.Session Session)
            => Party_Idv3.From(Session.CDRToken.CountryCode, Session.CDRToken.PartyId);

        #endregion

        #region (private) TellThePartners(Telling, Only = null)

        /// <summary>
        /// Send something to every partner there is a way to: over its line of
        /// OCPI, where it is connected so, and over HTTP otherwise - and say in
        /// the log how each took it.
        /// </summary>
        /// <param name="Telling">What they are told.</param>
        /// <param name="Only">The one partner it is for, where it is not for all.</param>
        private async Task TellThePartners(Telling      Telling,
                                           Party_Idv3?  Only   = null)
        {

            foreach (var (party, name, remote) in Partners().ToArray())
            {

                if (Only.HasValue && party != Only.Value)
                    continue;

                try
                {

                    if (CSMS.OCPILineTo(party, Label) is (var destination, var line))
                    {
                        if (await TellOverTheLine(Telling, party, name, destination, line) is false)
                            catchUp.Missed(party.ToString());
                    }

                    // No token and no versions URL of theirs yet, or none to be
                    // used: nowhere to send it.
                    else if (remote is not null && MayUseHTTPS(party) && cpoAPI.GetEMSPClient(remote) is { } client)
                        LogTold(Telling, name, "HTTP", await Telling.OverHTTP(client));

                }
                catch (Exception e)
                {
                    CSMS.Log.Warning($"{Telling.What} could not be sent to '{name}' over HTTP on OCPI {Label}: {e.Message}", "ocpi", Telling.Module, "partner");
                }

            }

        }

        #endregion

        #region (private) TellOverTheLine(Telling, Party, Name, Destination, Line)

        /// <summary>
        /// Send something to a partner over its line, and remember that it took
        /// it: false, where it is worth another try.
        /// </summary>
        private async Task<Boolean> TellOverTheLine(Telling            Telling,
                                                    Party_Idv3         Party,
                                                    String             Name,
                                                    NetworkingNode_Id  Destination,
                                                    OCPIMessageLine    Line)
        {

            var over = Line.Subprotocol ?? $"its line of OCPI {Label}";

            try
            {

                var result = await Telling.OverTheLine(Destination);

                LogTold(Telling, Name, over, result.IsAnswer
                                                 ? null
                                                 : $"{result.ErrorCode} {result.Description}".Trim());

                if (OCPICatchUp.IsWorthAnotherTry(result))
                    return false;

                // A part the partner has no whole of: it is sent the whole.
                if (Telling.Object is null)
                    return result.IsAnswer;

                catchUp.Taken(Party.ToString(), Telling.Object, Telling.LastUpdated);

                return true;

            }
            catch (Exception e)
            {
                CSMS.Log.Warning($"{Telling.What} could not be sent to '{Name}' over {over} on OCPI {Label}: {e.Message}", "ocpi", Telling.Module, "partner");
                return false;
            }

        }

        private void LogTold(Telling Telling, String Name, String Over, String? Refused)
        {

            if (Refused is null)
                CSMS.Log.Info   ($"{Telling.What} was sent to '{Name}' over {Over} on OCPI {Label}.", "ocpi", Telling.Module, "partner");
            else
                CSMS.Log.Warning($"{Telling.What} was not taken by '{Name}' over {Over} on OCPI {Label}: {Refused}", "ocpi", Telling.Module, "partner");

        }

        #endregion


        #region (private) LinesToThePartners() / CatchUp(Partner, Line)

        /// <summary>
        /// The lines to EMSPs that are up now, each by the party it is of.
        /// </summary>
        private IEnumerable<(String Partner, OCPIMessageLine Line)> LinesToThePartners()
        {
            foreach (var party in CSMS.OCPIPartnersOnLines(Label))
                if (CSMS.OCPILineTo(party, Label) is (_, var line))
                    yield return (party.ToString(), line);
        }

        /// <summary>
        /// Tell a partner over its line what it has not taken yet: the locations
        /// and tariffs of this operator, the tariffs that are no more, and the
        /// sessions of its own tokens that are not over, or not for a day.
        /// </summary>
        /// <returns>Whether it has everything now.</returns>
        private async Task<Boolean> CatchUp(String           Partner,
                                            OCPIMessageLine  Line)
        {

            var party  = Party_Idv3.Parse(Partner);
            var name   = Partners().FirstOrDefault(partner => partner.Party == party).Name ?? Partner;
            var today  = CSMS.TimeProvider.GetUtcNow() - TimeSpan.FromDays(1);

            // Each as it is when its turn comes, and not as it was at the first.
            IEnumerable<Telling> Everything()
            {

                foreach (var locationId in commonAPI.GetLocations(CSMS.PartyId).Select(location => location.Id).ToArray())
                    if (commonAPI.TryGetLocation(CSMS.PartyId, locationId, out var location))
                        yield return TheLocation(location);

                foreach (var tariffId in commonAPI.GetTariffs(CSMS.PartyId).Select(tariff => tariff.Id).Distinct().ToArray())
                    if (commonAPI.TryGetTariff(CSMS.PartyId, tariffId, out var tariff))
                        yield return TheTariff(tariff);

                foreach (var (tariffId, since) in goneTariffs.ToArray())
                    if (goneTariffs.ContainsKey(tariffId))
                        yield return NoTariff(tariffId, since);

                foreach (var sessionId in commonAPI.GetSessions(CSMS.PartyId).
                                                    Where (session => EMSPOf(session) == party &&
                                                                      (session.LastUpdated > today ||
                                                                       session.Status == SessionStatusType.ACTIVE)).
                                                    Select(session => session.Id).
                                                    ToArray())
                {
                    if (commonAPI.TryGetSession(CSMS.PartyId, sessionId, out var session))
                        yield return TheSession(session);
                }

            }

            using var everything = Everything().GetEnumerator();

            while (true)
            {

                // What is new is told in the same turn: a tariff that is removed
                // meanwhile is not sent after it was said that it is no more.
                await tellingLock.WaitAsync();

                try
                {

                    if (!everything.MoveNext())
                        return true;

                    var telling = everything.Current;

                    if (catchUp.HasTaken(Partner, telling.Object!, telling.LastUpdated))
                        continue;

                    // One that is not taken now for want of a line, or of a partner
                    // at the far end, speaks for the rest.
                    if (!await TellOverTheLine(telling, party, name, Line.FarEnd, Line))
                        return false;

                }
                finally
                {
                    tellingLock.Release();
                }

            }

        }

        #endregion

        #region (internal) StopTelling()

        /// <summary>
        /// This CSMS ends: nobody is told anything on its own any more.
        /// </summary>
        public override void StopTelling()
            => catchUp.Dispose();

        #endregion


        #region (private) PushToPartners(Id) / PushAllLocations() / PushAllTariffs()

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
        /// with, and what it has not taken when its line is up. A location
        /// taken away here is not taken back from a partner, because OCPI has
        /// no way to: it would have to be marked as removed.
        ///
        /// With its EVSEs, as the charging stations there said they stand.
        /// </remarks>
        private async Task PushToPartners(Location_Id Id)
        {
            if (commonAPI.TryGetLocation(CSMS.PartyId, Id, out var location))
                await TellThePartners(TheLocation(location));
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

        /// <summary>
        /// Send every tariff of this operator to its roaming partners, likewise.
        /// </summary>
        private async Task PushAllTariffs()
        {
            foreach (var tariff in commonAPI.GetTariffs(CSMS.PartyId).ToArray())
                await TellThePartners(TheTariff(tariff));
        }

        #endregion

        #region (private) TariffChanged(Tariff) / SessionChanged(Session)

        /// <summary>
        /// A tariff of this operator is new, is another now, or is no more: the
        /// partners are told how it stands when their turn comes. The library is
        /// not kept waiting for them.
        /// </summary>
        private void TariffChanged(V.Tariff Tariff)
        {

            if (Party_Idv3.From(Tariff.CountryCode, Tariff.PartyId) != CSMS.PartyId)
                return;

            InTheBackground(async () => {

                if (commonAPI.TryGetTariff(CSMS.PartyId, Tariff.Id, out var tariff))
                {
                    goneTariffs.TryRemove(Tariff.Id, out _);
                    catchUp.Forget($"no tariff {Tariff.Id}");
                    await TellThePartners(TheTariff(tariff));
                }

                else
                {
                    var since = goneTariffs.GetOrAdd(Tariff.Id, CSMS.TimeProvider.GetUtcNow());
                    catchUp.Forget($"tariff {Tariff.Id}");
                    await TellThePartners(NoTariff(Tariff.Id, since));
                }

            });

        }

        /// <summary>
        /// A session at this operator is new, or stands otherwise now: the EMSP
        /// of its token is told, and nobody else.
        /// </summary>
        private void SessionChanged(V.Session Session)
        {

            if (Party_Idv3.From(Session.CountryCode, Session.PartyId) != CSMS.PartyId)
                return;

            InTheBackground(async () => {
                if (commonAPI.TryGetSession(CSMS.PartyId, Session.Id, out var session))
                    await TellThePartners(TheSession(session), EMSPOf(session));
            });

        }

        private void InTheBackground(Func<Task> Tell)

            => _ = Task.Run(async () => {

                   await tellingLock.WaitAsync();

                   try
                   {
                       await Tell();
                   }
                   catch (Exception e)
                   {
                       CSMS.Log.Exception(e, $"OCPI {Label}: the partners could not be told what is new", "ocpi", "partner");
                   }
                   finally
                   {
                       tellingLock.Release();
                   }

               });

        #endregion

    }

}
