# CSMS

A C# .NET Charging Station Management System

A charge point operator in OCPI as well: a location of OCPI 2.3.0 names the
charging stations that stand there (`"stations": ["CS001"]`), their
StatusNotifications become the status of the location's EVSEs (`CS001-1`) and
are sent to the EMSPs - over their line of OCPI or over HTTP -, and an
`UNLOCK_CONNECTOR` of an EMSP is an UnlockConnector of OCPP 2.1 to the station.
See the README of the repository.
