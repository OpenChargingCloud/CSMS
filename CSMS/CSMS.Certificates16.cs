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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.OCPP;

using OCPPCommon       = cloud.charging.open.protocols.OCPP;
using OCPPv1_6         = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv1_6_CP      = cloud.charging.open.protocols.OCPPv1_6.CP;
using OCPPv1_6_CS      = cloud.charging.open.protocols.OCPPv1_6.CS;
using SigningUse       = cloud.charging.open.protocols.OCPPv2_1.CertificateSigningUse;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The certificates of the charging stations of OCPP 1.6, as those of
    /// OCPP 2.1 are: in the messages of the security extension of OCPP 1.6.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A station of OCPP 1.6 asks for its certificate with a SignCertificate
    /// that names no kind - it is always the certificate of the charge point,
    /// a ChargingStationCertificate in the words of OCPP 2.1 -, is sent it
    /// with a CertificateSigned, and is asked for a new one with an
    /// ExtendedTriggerMessage of SignChargePointCertificate.
    /// </para>
    /// <para>
    /// Its roots are those of OCPP 2.1 under other names: the
    /// CSMSRootCertificate of OCPP 2.1 is the CentralSystemRootCertificate of
    /// OCPP 1.6. What is installed on it is said in the words of OCPP 2.1,
    /// as for every station, and asked for kind by kind, as OCPP 1.6 has it.
    /// </para>
    /// <para>
    /// What OCPP 1.6 has no message for stays OCPP 2.1's: the status of a
    /// certificate (GetCertificateStatus), the key pins of the stations
    /// behind a local controller, and the SSH keys a station enrols
    /// (SignSSHKey).
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region (private) BuildCertificates16()

        /// <summary>
        /// The CSRs of the charging stations of OCPP 1.6 to the PKI, and a
        /// station of OCPP 1.6 accepted with its BootNotification looked at for
        /// what runs out and what roots it lacks.
        /// </summary>
        private void BuildCertificates16()
        {

            csms16.SignCertificateProcessor = SignCertificate16;

            csms16.OCPP.OUT.OnSignCertificateResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (answerSent.TryRemove(request, out var sent))
                    sent.TrySetResult();

                return Task.CompletedTask;

            };

            csms16.OCPP.OUT.OnBootNotificationResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (response.Status == OCPPv1_6.RegistrationStatus.Accepted &&
                    request.NetworkPath.Source.ToString() is String station &&
                    IsAStation(station))
                {
                    _ = Task.Run(() => RenewDueCertificates(station));
                    _ = Task.Run(() => InstallRootsEverywhere(station));
                }

                return Task.CompletedTask;

            };

        }

        #endregion

        #region (private) SignCertificate16(Timestamp, Sender, Connection, Request, CancellationToken)

        /// <summary>
        /// A charging station's SignCertificate request of OCPP 1.6: answered
        /// at once, and the certificate sent on once the PKI has signed it - as
        /// one of OCPP 2.1 is.
        /// </summary>
        private Task<OCPPv1_6_CS.SignCertificateResponse> SignCertificate16(DateTimeOffset                      Timestamp,
                                                                            IEventSender                        Sender,
                                                                            IMessageConnection                  Connection,
                                                                            OCPPv1_6_CP.SignCertificateRequest  Request,
                                                                            CancellationToken                   CancellationToken)
        {

            // Without a type, the charge point's own certificate, as the
            // security extension has it; with one, the kind it names - and the
            // certificate goes back with that type, to the key it was for.
            var type    = Request.CertificateType is String named
                              ? SigningUse.TryParse(named, out var use) ? use : (SigningUse?) null
                              : SigningUse.ChargingStationCertificate;

            if (type is null)
            {

                Log.Warning($"The SignCertificate request of '{Request.NetworkPath.Source}' for a {Request.CertificateType} was rejected: this CSMS signs no {Request.CertificateType}.", "ocpp", "certificate", "station");

                return Task.FromResult(new OCPPv1_6_CS.SignCertificateResponse(Request, OCPPv1_6.GenericStatus.Rejected));

            }

            var refused = BeginSigning(Request,
                                       Request.NetworkPath.Source.ToString(),
                                       type.Value,
                                       Request.CSR,
                                       async pem => {

                                           var response = await csms16.OCPP.OUT.CertificateSigned(
                                                                    new OCPPv1_6_CS.CertificateSignedRequest(
                                                                        SourceRouting.To(Request.NetworkPath.Source),
                                                                        OCPPCommon.CertificateChain.Parse(pem),
                                                                        CertificateType: Request.CertificateType
                                                                    )
                                                                );

                                           return (response.Status.ToString(), "");

                                       });

            return Task.FromResult(
                       new OCPPv1_6_CS.SignCertificateResponse(
                           Request,
                           refused is null
                               ? OCPPv1_6.GenericStatus.Accepted
                               : OCPPv1_6.GenericStatus.Rejected
                       )
                   );

        }

        #endregion

        #region (private static) RootUse16(CertificateType) / CertificateType21(Use)

        /// <summary>
        /// A kind of root in the words of OCPP 1.6, from those of OCPP 2.1 - or
        /// null, where OCPP 1.6 has none of that kind.
        /// </summary>
        private static OCPPv1_6.CertificateUse? RootUse16(String CertificateType)

            => CertificateType switch {
                   "CSMSRootCertificate"          => OCPPv1_6.CertificateUse.CentralSystemRootCertificate,
                   "ManufacturerRootCertificate"  => OCPPv1_6.CertificateUse.ManufacturerRootCertificate,
                   "V2GRootCertificate"           => OCPPv1_6.CertificateUse.V2GRootCertificate,
                   "MORootCertificate"            => OCPPv1_6.CertificateUse.MORootCertificate,
                   _                              => null
               };

        /// <summary>
        /// A kind of root in the words of OCPP 2.1, from those of OCPP 1.6.
        /// </summary>
        private static String CertificateType21(OCPPv1_6.CertificateUse Use)

            => Use == OCPPv1_6.CertificateUse.CentralSystemRootCertificate
                   ? "CSMSRootCertificate"
                   : Use.ToString();

        #endregion

        #region (private) InstalledOn16(Station, Id)

        /// <summary>
        /// The certificates a charging station of OCPP 1.6 has installed: asked
        /// kind by kind - its CentralSystemRootCertificates and its
        /// ManufacturerRootCertificates, and the kinds of the roots this CSMS
        /// keeps -, and said in the words of OCPP 2.1.
        /// </summary>
        private async Task<StationCertificatesAnswer> InstalledOn16(String             Station,
                                                                    NetworkingNode_Id  Id)
        {

            var asked     = new List<OCPPv1_6.CertificateUse> {
                                OCPPv1_6.CertificateUse.CentralSystemRootCertificate,
                                OCPPv1_6.CertificateUse.ManufacturerRootCertificate
                            };

            foreach (var use in StationRoots.All.Select(root => RootUse16(root.CertificateType)).OfType<OCPPv1_6.CertificateUse>())
                if (!asked.Contains(use))
                    asked.Add(use);

            var roots     = StationRoots.All;
            var installed = new List<InstalledCertificate>();

            foreach (var use in asked)
            {

                // The two kinds every station of OCPP 1.6 knows have to be
                // answered; one of the others it may not know of.
                var mustBeAnswered = use == OCPPv1_6.CertificateUse.CentralSystemRootCertificate ||
                                     use == OCPPv1_6.CertificateUse.ManufacturerRootCertificate;

                try
                {

                    var response = await csms16.OCPP.OUT.GetInstalledCertificateIds(
                                             new OCPPv1_6_CS.GetInstalledCertificateIdsRequest(
                                                 SourceRouting.To(Id),
                                                 use,
                                                 NetworkPath: FromThisCSMS
                                             )
                                         );

                    var answer   = response.Status.ToString();

                    if (answer == "NotFound")
                        continue;

                    if (answer != "Accepted")
                    {

                        if (mustBeAnswered)
                            return new StationCertificatesAnswer(true, answer, $"'{Station}' answered {answer} for its {use}s.");

                        continue;

                    }

                    foreach (var hash in response.CertificateHashData)
                    {

                        var root = roots.FirstOrDefault(root => root.Is(hash.HashAlgorithm.ToString(), hash.IssuerNameHash, hash.IssuerPublicKeyHash, hash.SerialNumber));

                        installed.Add(new InstalledCertificate(CertificateType21(use),
                                                               hash.HashAlgorithm.ToString(),
                                                               hash.IssuerNameHash,
                                                               hash.IssuerPublicKeyHash,
                                                               hash.SerialNumber,
                                                               0,
                                                               root?.Id,
                                                               root?.Subject));

                    }

                }
                catch (Exception e)
                {

                    if (mustBeAnswered)
                        return new StationCertificatesAnswer(true, "failed", $"'{Station}' could not be asked: {e.Message}");

                }

            }

            return new StationCertificatesAnswer(true, "Accepted", null, installed);

        }

        #endregion

        #region (private) InstallRoot16(Station, Id, Root)

        /// <summary>
        /// Install a root on a charging station of OCPP 1.6, under the name
        /// OCPP 1.6 has for its kind.
        /// </summary>
        private async Task<StationCertificatesAnswer> InstallRoot16(String             Station,
                                                                    NetworkingNode_Id  Id,
                                                                    StationRoot        Root)
        {

            if (RootUse16(Root.CertificateType) is not OCPPv1_6.CertificateUse use)
                return new StationCertificatesAnswer(false, "NotSupported", $"'{Station}' speaks OCPP 1.6, which has no {Root.CertificateType}.");

            try
            {

                var response = await csms16.OCPP.OUT.InstallCertificate(
                                         new OCPPv1_6_CS.InstallCertificateRequest(
                                             SourceRouting.To(Id),
                                             use,
                                             OCPPCommon.Certificate.Parse(Root.PEM),
                                             NetworkPath: FromThisCSMS
                                         )
                                     );

                var said     = response.Status.ToString();

                return new StationCertificatesAnswer(true, said, said == "Accepted" ? null : $"'{Station}' answered {said}.");

            }
            catch (Exception e)
            {
                return new StationCertificatesAnswer(true, "failed", $"'{Station}' could not be asked: {e.Message}");
            }

        }

        #endregion

        #region (private) DeleteFrom16(Station, Id, HashAlgorithm, IssuerNameHash, IssuerKeyHash, SerialNumber)

        /// <summary>
        /// Delete a certificate from a charging station of OCPP 1.6.
        /// </summary>
        private async Task<StationCertificatesAnswer> DeleteFrom16(String             Station,
                                                                   NetworkingNode_Id  Id,
                                                                   String             HashAlgorithm,
                                                                   String             IssuerNameHash,
                                                                   String             IssuerKeyHash,
                                                                   String             SerialNumber)
        {

            if (!Enum.TryParse<OCPPv1_6.HashAlgorithms>(HashAlgorithm, true, out var hashAlgorithm) ||
                hashAlgorithm == OCPPv1_6.HashAlgorithms.Unknown)
            {
                return new StationCertificatesAnswer(false, "NotSupported", $"'{Station}' speaks OCPP 1.6, which has no hash algorithm '{HashAlgorithm}'.");
            }

            try
            {

                var response = await csms16.OCPP.OUT.DeleteCertificate(
                                         new OCPPv1_6_CS.DeleteCertificateRequest(
                                             SourceRouting.To(Id),
                                             new OCPPv1_6.CertificateHashData(hashAlgorithm,
                                                                              IssuerNameHash,
                                                                              IssuerKeyHash,
                                                                              SerialNumber),
                                             NetworkPath: FromThisCSMS
                                         )
                                     );

                var said     = response.Status.ToString();

                return new StationCertificatesAnswer(true, said, said == "Accepted" ? null : $"'{Station}' answered {said}.");

            }
            catch (Exception e)
            {
                return new StationCertificatesAnswer(true, "failed", $"'{Station}' could not be asked: {e.Message}");
            }

        }

        #endregion

        #region (private) AskToRenew16(Station, Id, CertificateType)

        /// <summary>
        /// Ask a charging station of OCPP 1.6 with ExtendedTriggerMessage for a
        /// SignCertificate of the given kind.
        /// </summary>
        private async Task<CertificateRenewal> AskToRenew16(String             Station,
                                                            NetworkingNode_Id  Id,
                                                            String             CertificateType)
        {

            var trigger = CertificateType switch {
                              "ChargingStationCertificate"  => OCPPv1_6.MessageTrigger.SignChargePointCertificate,
                              "V2GCertificate"              => OCPPv1_6.MessageTrigger.SignV2GCertificate,
                              // OCPP 1.6 has no trigger of its own for it: a
                              // station with a station key answers this one
                              // with the CSR of that key.
                              "ChargingTicketCertificate"   => OCPPv1_6.MessageTrigger.SignChargePointCertificate,
                              _                             => (OCPPv1_6.MessageTrigger?) null
                          };

            if (trigger is null)
                return new CertificateRenewal(false, NotSigned, $"This CSMS signs no {CertificateType}.");

            try
            {

                var response = await csms16.OCPP.OUT.ExtendedTriggerMessage(
                                         new OCPPv1_6_CS.ExtendedTriggerMessageRequest(
                                             SourceRouting.To(Id),
                                             trigger.Value,
                                             NetworkPath: FromThisCSMS
                                         )
                                     );

                var answer   = response.Status.ToString();

                return new CertificateRenewal(true,
                                              answer,
                                              answer == "Accepted"
                                                  ? null
                                                  : $"'{Station}' answered {answer}.");

            }
            catch (Exception e)
            {
                return new CertificateRenewal(true, "failed", $"'{Station}' could not be asked: {e.Message}");
            }

        }

        #endregion

    }

}
