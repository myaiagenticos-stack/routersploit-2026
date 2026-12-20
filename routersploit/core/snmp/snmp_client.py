import asyncio
import importlib

# pysnmp is an OPTIONAL dependency, imported lazily on first use so that
# a missing/incompatible pysnmp never breaks importing the framework or
# listing/loading modules that merely subclass SNMPClient.
# Supported API: pysnmp >= 6 (lextudio) pysnmp.hlapi.v3arch.asyncio with
# get_cmd; older pysnmp.hlapi.asyncio with getCmd is accepted as fallback.

SNMP_INSTALL_HINT = (
    "pysnmp is required for SNMP support but is not installed or is "
    "incompatible (need pysnmp>=6 providing pysnmp.hlapi.v3arch.asyncio); "
    "install it with: pip install 'pysnmp>=6'"
)

_pysnmp_api = None


class SNMPUnavailableError(ImportError):
    """Raised when pysnmp is missing or its API is incompatible."""


def _load_pysnmp():
    """Import pysnmp lazily; return dict of the symbols we use.

    Raises SNMPUnavailableError with an install hint on any failure.
    """
    global _pysnmp_api
    if _pysnmp_api is not None:
        return _pysnmp_api

    last_error = None
    for module_name, get_name in (
        ("pysnmp.hlapi.v3arch.asyncio", "get_cmd"),
        ("pysnmp.hlapi.asyncio", "getCmd"),
        ("pysnmp.hlapi.asyncio", "get_cmd"),
    ):
        try:
            module = importlib.import_module(module_name)
            api = {
                "SnmpEngine": module.SnmpEngine,
                "CommunityData": module.CommunityData,
                "UdpTransportTarget": module.UdpTransportTarget,
                "ContextData": module.ContextData,
                "ObjectType": module.ObjectType,
                "ObjectIdentity": module.ObjectIdentity,
                "get_cmd": getattr(module, get_name),
            }
        except Exception as err:  # ImportError, AttributeError, ...
            last_error = err
            continue
        _pysnmp_api = api
        return api

    raise SNMPUnavailableError(
        "{} (import error: {})".format(SNMP_INSTALL_HINT, last_error)
    ) from last_error


from routersploit.core.exploit.exploit import Exploit
from routersploit.core.exploit.exploit import Protocol
from routersploit.core.exploit.option import OptBool
from routersploit.core.exploit.printer import print_success
from routersploit.core.exploit.printer import print_error


SNMP_TIMEOUT = 15.0


class SNMPCli:
    """ SNMP Client provides methods to handle communication with SNMP server """

    _unavailable_warned = False

    def __init__(self, snmp_target: str, snmp_port: int, verbosity: bool = False) -> None:
        """ SNMP client constructor

        :param str snmp_target: target SNMP server ip address
        :param port snmp_port: target SNMP server port
        :param bool verbosity: display verbose output
        :return None:
        """

        self.snmp_target = snmp_target
        self.snmp_port = snmp_port
        self.verbosity = verbosity

        self.peer = "{}:{}".format(self.snmp_target, snmp_port)

    def get(self, community_string: str, oid: str, version: int = 1, retries: int = 0) -> bytes:
        """ Get OID from SNMP server

        :param str community_string: SNMP server community string
        :param str oid: SNMP server oid
        :param int version: SNMP protocol version
        :param int retries: number of retries
        :return bytes: SNMP server response
        """

        try:
            _load_pysnmp()
        except SNMPUnavailableError as err:
            if not SNMPCli._unavailable_warned:
                SNMPCli._unavailable_warned = True
                print_error(self.peer, str(err), verbose=True)
            return None

        return asyncio.run(self.get_cmd(
            community_string,
            oid,
            version,
            retries
        ))

    async def get_cmd(self, community_string: str, oid: str, version: int, retries: int):
        """ Retrieves OID from SNMP server

        :param str community_string: SNMP server community string
        :param str oid: SNMP server oid
        :param int version: SNMP protocol version
        :param int retries: number of retries
        :return bytes: SNMP server response
        """

        api = _load_pysnmp()

        snmpEngine = api["SnmpEngine"]()

        iterator = api["get_cmd"](
            snmpEngine,
            api["CommunityData"](community_string, mpModel=version),
            await api["UdpTransportTarget"].create((self.snmp_target, self.snmp_port), timeout=SNMP_TIMEOUT, retries=retries),
            api["ContextData"](),
            api["ObjectType"](api["ObjectIdentity"](oid))
        )

        errorIndication, errorStatus, errorIndex, varBinds = await iterator
        snmpEngine.close_dispatcher()

        if errorIndication or errorStatus:
            print_error(self.peer, "SNMP invalid community string: '{}'".format(community_string), verbose=self.verbosity)
        else:
            print_success(self.peer, "SNMP valid community string found: '{}'".format(community_string), verbose=self.verbosity)
            return varBinds

        return None


# pylint: disable=no-member
class SNMPClient(Exploit):
    """ SNMP Client exploit """

    target_protocol = Protocol.SNMP

    verbosity = OptBool(True, "Enable verbose output: true/false")

    def snmp_create(self, target: str = None, port: int = None) -> SNMPCli:
        """ Create SNMP client

        :param str target: target SNMP server ip address
        :param int port: target SNMP server port
        :return SNMPCli: SNMP client object
        """

        snmp_target = target if target else self.target
        snmp_port = port if port else self.port

        snmp_client = SNMPCli(snmp_target, snmp_port, verbosity=self.verbosity)
        return snmp_client
