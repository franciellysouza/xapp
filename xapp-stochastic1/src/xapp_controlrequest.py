# Bibliotecas OSC
from ricxappframe.xapp_frame import Xapp
import ricxappframe.rmr.rmr as rmr
from mdclogpy import Logger, Level
from ricxappframe import xapp_rest

# Outras bibliotecas
from threading import Thread
import signal
import json
import requests
from typing import Dict
import asn1tools
import os
from pycrate_asn1rt.err import ASN1ObjErr
from e2ap import E2AP_PDU_Descriptions

# ==============================================================================
# CONFIGURAÇÕES E CONSTANTES E2SM-RC
# ==============================================================================
RIC_STYLE_TYPE_RADIO_ACCESS_CONTROL = 4
CONTROL_ACTION_ID_UE_ADMISSION = 1  # Action 1 = UE Admission Control (Conectar)
RIC_CONTROL_REQ = 12040             # ID RMR para Control Request

class XappStochastic:
    def __init__(self):
        self.logger = Logger(name="XappStochastic")
        self.logger.set_level(Level.DEBUG)
        self.logger.info("Inicializando a xApp.")

        self._xapp = Xapp(entrypoint=self._entrypoint, rmr_port=4560, use_fake_sdl=False)
        self._shutdown = False 
        self._thread = True 
        self._ready = False
        self.subscription_responses: Dict[int, Dict] = {} 
        self.sub_id_to_node: Dict[str, str] = {} 
        
        # Compila os arquivos ASN.1 (E2AP e E2SM)
        self.asn_compiler = self._compile_asn1()

        signal.signal(signal.SIGTERM, self._handle_signal)
        signal.signal(signal.SIGQUIT, self._handle_signal)
        signal.signal(signal.SIGINT, self._handle_signal)
        
        self.http_server = xapp_rest.ThreadedHTTPServer("0.0.0.0", 8080)
        # (Seus handlers HTTP mantidos aqui...)
        self.http_server.handler.add_handler(self.http_server.handler, method="POST", name="sub_resp", uri="/ric/v1/subscriptions/response", callback=self.subscription_response_handler)
        self.http_server.start() 

        self._ready = True
        self.logger.info("xApp is ready.")

    def _compile_asn1(self):
        """Carrega e compila os arquivos ASN.1 necessários."""
        base_dir = os.path.dirname(__file__)
        schema_files = [
            os.path.join(base_dir, "E2SM-RC-R003-v03.00.asn1"),
            os.path.join(base_dir, "E2SM-R003-v03.00.asn1"),
            os.path.join(base_dir, "E2AP-R003-v03.00.asn1")
        ]
        return asn1tools.compile_files(schema_files, codec="per")

    def _handle_signal(self, signum: int, frame):
        self.logger.info("Sinal recebido para parar a xApp.")
        self.stop() 

    def stop(self):
        self._shutdown = True
        self._xapp.stop()
        self.http_server.stop()
        
    def _entrypoint(self, _):
        if self._thread:
            Thread(target=self._loop).start()
        else:
            self._loop()

    # ==========================================================================
    # MÉTODOS PARA CONSTRUÇÃO DA MENSAGEM DE CONTROLE (CONNECT / ADMISSION)
    # ==========================================================================

    def _build_control_header_asn1(self, ue_id):
        """
        Constrói o cabeçalho E2SM indicando a ação de ADMISSÃO (Action ID 1).
        """
        header_dict = {
            'ueID': {
                'gNB-UEID': {
                    'amf-UE-NGAP-ID': ue_id,
                    'guami': {
                        'pLMNIdentity': b'\x00\xF1\x10', 
                        'aMFRegionID': b'\x80',
                        'aMFSetID': b'\x00\x04',
                        'aMFPointer': b'\x01'
                    }
                }
            },
            'ric-Style-Type': RIC_STYLE_TYPE_RADIO_ACCESS_CONTROL,
            'ric-ControlAction-ID': CONTROL_ACTION_ID_UE_ADMISSION, # ID 1 = Connect
            'ric-ControlDecision': 'accept'
        }
        
        e2sm_header = {
            'ric-controlHeader-formats': {
                'controlHeader-Format1': header_dict
            }
        }
        return self.asn_compiler.encode('E2SM-RC-ControlHeader', e2sm_header)

    def _build_control_message_asn1(self, target_nr_cgi_hex="00F11000000010"):
        """
        Constrói a mensagem E2SM com a hierarquia de parâmetros para UE ADMISSION.
        Hierarquia (Seção 8.4.5.1):
        ID 1 (Primary Cell ID) -> ID 2 (Choice) -> ID 3 (NR Cell) -> ID 4 (NR CGI)
        """
        
        # Nível 4: NR CGI (Elemento com valor em Octet String)
        # ID 4 definido na norma para NR CGI dentro desta estrutura
        val_bytes = bytes.fromhex(target_nr_cgi_hex)
        item_id_4_cgi = {
            'ranParameter-ID': 4, 
            'ranParameter-valueType': {
                'ranP-Choice-ElementFalse': {
                    'ranParameter-value': {'valueOctS': val_bytes}
                }
            }
        }

        # Nível 3: NR Cell (Estrutura)
        item_id_3_nr_cell = {
            'ranParameter-ID': 3,
            'ranParameter-valueType': {
                'ranP-Choice-Structure': {
                    'ranParameter-Structure': {
                        'sequence-of-ranParameters': [item_id_4_cgi]
                    }
                }
            }
        }

        # Nível 2: Choice Primary Cell (Estrutura)
        item_id_2_choice = {
            'ranParameter-ID': 2,
            'ranParameter-valueType': {
                'ranP-Choice-Structure': {
                    'ranParameter-Structure': {
                        'sequence-of-ranParameters': [item_id_3_nr_cell]
                    }
                }
            }
        }

        # Nível 1: Target Primary Cell ID (Raiz da mensagem)
        item_id_1_root = {
            'ranParameter-ID': 1,
            'ranParameter-valueType': {
                'ranP-Choice-Structure': {
                    'ranParameter-Structure': {
                        'sequence-of-ranParameters': [item_id_2_choice]
                    }
                }
            }
        }

        e2sm_msg = {
            'ric-controlMessage-formats': {
                'controlMessage-Format1': {
                    'ranP-List': [item_id_1_root]
                }
            }
        }
        
        return self.asn_compiler.encode('E2SM-RC-ControlMessage', e2sm_msg)

    def send_ue_connection_request(self, meid, ue_id, target_cell_hex):
        """
        Empacota e envia a mensagem RIC Control Request via RMR.
        """
        self.logger.info(f"Enviando Pedido de CONEXÃO (Admission) para UE {ue_id} na célula {target_cell_hex}")
        
        try:
            # 1. Codifica partes E2SM
            encoded_header = self._build_control_header_asn1(ue_id)
            encoded_message = self._build_control_message_asn1(target_cell_hex)

            # 2. Constrói Envelope E2AP
            e2ap_pdu = {
                'procedureCode': 4, # id-RICcontrol
                'criticality': 'reject',
                'value': {
                    'RICcontrolRequest': {
                        'protocolIEs': [
                            {
                                'id': 29, # id-RICrequestID
                                'criticality': 'reject',
                                'value': {'ricRequestorID': 1, 'ricInstanceID': 1}
                            },
                            {
                                'id': 5, # id-RANfunctionID
                                'criticality': 'reject',
                                'value': 1 # Ajuste conforme o ID da Função RC do seu E2Sim
                            },
                            {
                                'id': 22, # id-RICcontrolHeader
                                'criticality': 'reject',
                                'value': encoded_header
                            },
                            {
                                'id': 23, # id-RICcontrolMessage
                                'criticality': 'reject',
                                'value': encoded_message
                            },
                            {
                                'id': 21, # id-RICcontrolAckRequest
                                'criticality': 'reject',
                                'value': 'ack'
                            }
                        ]
                    }
                }
            }
            
            # 3. Codifica E2AP final
            encoded_e2ap = self.asn_compiler.encode('E2AP-PDU', ('initiatingMessage', e2ap_pdu))

            # 4. Envia via RMR
            meid_bytes = meid.encode('utf-8') if isinstance(meid, str) else meid
            
            success = self._xapp.rmr_send(
                payload=encoded_e2ap,
                mtype=RIC_CONTROL_REQ,
                meid=meid_bytes
            )
            
            if success:
                self.logger.info("RIC Control Request (Connect) enviado com SUCESSO.")
            else:
                self.logger.error("FALHA ao enviar RIC Control Request.")

        except Exception as e:
            self.logger.error(f"Erro na construção/envio: {e}")
            
    def _loop(self):
        """Loop principal de processamento RMR."""
        e2ap_pdu_decoder = E2AP_PDU_Descriptions.E2AP_PDU

        while not self._shutdown:
            for summary, sbuf in self._xapp.rmr_get_messages():
                try:
                    # Decodifica payload recebido (Indication)
                    e2ap_pdu_decoder.from_aper(summary.get("payload"))
                    pdu = e2ap_pdu_decoder.get_val()

                    if pdu[0] == 'initiatingMessage':
                        ies = e2ap_pdu_decoder.get_val_at(['initiatingMessage', 'value', 'RICindication', 'protocolIEs'])
                        
                        ric_indication_message = next(
                            (ie['value'][1] for ie in ies if ie['value'][0] == 'RICindicationMessage'), None
                        )
                        
                        # Decodifica E2SM para log
                        decoded_ric = self.asn_compiler.decode('E2SM-RC-IndicationMessage', ric_indication_message)
                        self.logger.info(f"Indication Recebida: {repr(decoded_ric)}")

                        # -----------------------------------------------------------
                        # GATILHO: Enviar Mensagem de Conexão ao receber Indicação
                        # -----------------------------------------------------------
                        target_ue = 1001 # ID do UE a ser conectado
                        # ID da célula alvo (PLMN + CellID) onde conectar
                        target_cell = "00F11000000010" 
                        current_meid = summary.get("meid", b"gnb_001_001_000100")

                        self.send_ue_connection_request(current_meid, target_ue, target_cell)
                        
                    else:
                        pass # Ignora outras mensagens por enquanto

                except ASN1ObjErr as ex:
                    self.logger.error(f"Erro decodificação ASN1: {ex}")
                except Exception as e:
                    self.logger.error(f"Erro genérico no loop: {e}")
    
    def extract_primary_nr_cgi(self, data):
        """
        Percorre toda a estrutura e retorna o valueOctS associado ao ranParameter-ID 10001.
        """
        
        def walk(x):
            if isinstance(x, dict):
                # Se for o ranParameter-ID alvo
                if (
                    x.get("ranParameter-ID") == 10001 
                    and isinstance(x.get("ranParameter-valueType"), tuple)
                    and x["ranParameter-valueType"][1].get("ranParameter-value")
                ):
                    v = x["ranParameter-valueType"][1]["ranParameter-value"]
                    if v[0] == "valueOctS":
                        return v[1]  # bytes
                # Continua percorrendo
                for v in x.values():
                    r = walk(v)
                    if r is not None:
                        return r

            elif isinstance(x, list):
                for item in x:
                    r = walk(item)
                    if r is not None:
                        return r

            elif isinstance(x, tuple):
                for item in x:
                    r = walk(item)
                    if r is not None:
                        return r

            return None

        octets = walk(data)

        if octets is None:
            return None

        # Representação padrão: string hex
        return octets.hex().upper()
    
    def _loop(self):
        """
        Loop principal da xApp: recebe mensagens RMR, decodifica ASN.1 e extrai métricas.
        """
        base_dir = os.path.dirname(__file__)

        # Compilar schemas ASN.1
        schema_files = [
            os.path.join(base_dir, "E2SM-RC-R003-v03.00.asn1"),
            os.path.join(base_dir, "E2SM-R003-v03.00.asn1")
        ]

        asn = asn1tools.compile_files(schema_files, codec="per")
        #raw_data = summary[rmr.RMR_MS_PAYLOAD]
        e2ap_pdu = E2AP_PDU_Descriptions.E2AP_PDU

        while not self._shutdown:
            # Pega todas as mensagens RMR recebidas
            for summary, sbuf in self._xapp.rmr_get_messages():
                """payload_bytes = summary.get("payload")
                
                #dec = asn.decode('E2AP-PDU', payload_bytes)
                
                e2ap_pdu.from_aper(payload_bytes)

                # extrai o valor decodificado (dict)
                pdu = e2ap_pdu.get_val()
                ric_indication_message = None
                protocol_ies = pdu[1]['value'][1]['protocolIEs']

                ric_indication_message = next(
                    (ie['value'][1] for ie in protocol_ies if ie['value'][0] == 'RICindicationMessage'),
                    None
                )
                
                decoded_ric = asn.decode('E2SM-RC-IndicationMessage', ric_indication_message)
                self.logger.info(f"Mensagem: {repr(decoded_ric)}")
                
                nr_cgi = self.extract_primary_nr_cgi(decoded_ric)
                print(nr_cgi)"""

                #sleep(2)
                try:
                    e2ap_pdu.from_aper(summary.get("payload"))    # raises ASN1ObjErr
                    pdu = e2ap_pdu.get_val()
                    self.logger.debug(f"E2AP Indication PDU is {pdu}")

                    if pdu[0] == 'initiatingMessage':
                        ies = e2ap_pdu.get_val_at(['initiatingMessage', 'value', 'RICindication', 'protocolIEs'])   # raises ASN1Err
                        ric_indication_message = next(
                            (ie['value'][1] for ie in ies if ie['value'][0] == 'RICindicationMessage'),
                            None
                        )
                        #self.logger.info("Mensagem_bytes: %r", ric_indication_message)
                        decoded_ric = asn.decode('E2SM-RC-IndicationMessage', ric_indication_message)
                        self.logger.info(f"Mensagem: {repr(decoded_ric)}")
                        
                    else:
                        self.logger.error(f"Expecting PDU initiatingMessage, but got {pdu[0]}")

                except ASN1ObjErr as ex:
                        self.logger.error(f"Unable to decode E2AP Indication. Reason: {type(ex).__name__} - {ex}")
            
    def start(self):
        """Inicia a xApp."""
        self.subscribe_to_e2_nodes()
        self._xapp.run() 
        
    def subscription_response_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP POST /ric/v1/subscriptions/response request.
        """
        sub_resp = json.loads(data.decode())
        self.logger.info(f"SubResp: {sub_resp}")
        self.logger.info("Received POST /ric/v1/subscriptions/response request with data {}.".format(sub_resp))
        nodeb = self.sub_id_to_node[sub_resp["SubscriptionId"]]
        self.subscription_responses[nodeb]["SubscriptionInstances"] = sub_resp["SubscriptionInstances"]
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="ACK subscription response"
        ) # Initiating HTTP response
        return response
        
    def resubscribe_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/resubscribe request.
        """
        self.logger.info("Received GET /ric/v1/resubscribe request, resubscribing to E2 Nodes")
        self.unsubscribe_from_e2_nodes()
        self.subscribe_to_e2_nodes()
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="ACK subscription response"
        ) # Initiating HTTP response
        return response
        
    def subscribe_to_e2_nodes(self):
        """
        Subscribes to all available E2 nodes.
        """
        e2_nodes = self._xapp.GetListNodebIds()
        
        sub_trs_id = self._xapp.sdl_get(namespace="xappstochastic", key="subscription_transaction_id")
        if sub_trs_id is None:
            sub_trs_id = 54321
        for node in e2_nodes:
            self.logger.info(f"Subscribing to node {node.inventory_name}") # We use the inventory name as the node ID 

            # Sending the subscription request
            resp = requests.post(
                "http://service-ricplt-submgr-http.ricplt.svc.cluster.local:8088/ric/v1/subscriptions",
                json=self.generate_subscription_request(node.inventory_name, sub_trs_id)
            )
            #data = resp.json() # {"SubscriptionId": "my_string_id", "SubscriptionInstances": null}
            self.logger.info(f"Response: {resp}")
            if resp.status_code == 204 or not resp.text.strip():
                self.logger.error("Empty response received from submgr")
                return

            try:
                data = resp.json()
                self.logger.info(f"Data: {data}")
            except requests.exceptions.JSONDecodeError:
                self.logger.error(f"Invalid JSON response: {resp.text}")
                return

            status = resp.status_code
            reason = resp.reason

            self.sub_id_to_node[data["SubscriptionId"]] = node.inventory_name
            self.subscription_responses[node.inventory_name] = data
            self.logger.debug(f"Subscription response from {node.inventory_name}: status = {status}, reason = {reason}, data = {data}")
            self._xapp.sdl_set(namespace="xappstochastic", key="subscription_transaction_id", value=sub_trs_id+1) # Update sub_trs_id on SDL
        
    def unsubscribe_from_e2_nodes(self):
        """
        Unsubscribes from all subscribed E2 nodes (stored in the self.subscription_responses dict).
        """
                
        for sub_id in self.sub_id_to_node.keys():
            resp = requests.delete(
                f"http://service-ricplt-submgr-http.ricplt.svc.cluster.local:8088/ric/v1/subscriptions/{sub_id}"
            )
            status = resp.status_code
            reason = resp.reason
            self.logger.info(f"Unsubscribe from sub id {sub_id}: status = {status}, reason = {reason}")
    
    def config_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/config request.
        """
        #self.logger.info("Received GET /ric/v1/config request with content type {}.".format(ctype))
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="Config data"
        ) # Initiating HTTP response
        response['payload'] = json.dumps(self._xapp._config_data) # Payload = the xApp config-file
        #self.logger.debug("Config handler response: {}.".format(response))
        return response
    
    def liveness_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/health/alive request.
        """
        #self.logger.info("Received GET /ric/v1/health/alive request with content type {}.".format(ctype))
        response = xapp_rest.initResponse(
            status=200, # Status = 200 OK
            response="Liveness"
        ) # Initiating HTTP response
        response['payload'] = json.dumps({"status": "Healthy"}) # Payload = status: Healthy
        #self.logger.debug("Liveness handler response: {}.".format(response))
        return response

    def readiness_handler(self, name:str, path:str, data:bytes, ctype:str):
        """
        Handler for the HTTP GET /ric/v1/health/ready request.
        """
        #self.logger.info("Received GET /ric/v1/health/ready request with content type {}.".format(ctype))
        if self._ready:
            response = xapp_rest.initResponse(
                status=200, # Status = 200 OK
                response="Readiness"
            ) # Initiating HTTP response
            response['payload'] = json.dumps({"status": "Ready"}) # Payload = status: Healthy
        else:
            response = xapp_rest.initResponse(
                status=503, # Status = 503 Service Unavailable
                response="Readiness"
            )
            response['payload'] = json.dumps({"status": "Not ready"})
        #self.logger.debug("Readiness handler response: {}.".format(response))
        return response
    # ------------------ SUBSCRIPTION REQUEST JSON

    
    def generate_subscription_request(self, inventory_name, subscription_transaction_id):  
        eventtrigger = {
            "uEInfoChange-List": [
                {
                    "ric-eventTriggerCondition-ID": 1,
                    "triggerType": (
                        "triggerType-Choice-RRCstate", 
                        {
                            "rrcState-List": [
                                {
                                    "stateChangedTo": "rrc-connected"
                                }
                            ]
                        }
                    )
                }
            ]
        } 
        
        action_definition = {
        "ric-Style-Type": 4,
        "ric-actionDefinition-formats": (
            "actionDefinition-Format1",
            {
                "ranP-ToBeReported-List": [
                    {
                        'ranParameter-ID': 202,
                        'ranParameter-valueType': (
                            'ranP-Choice-ElementTrue',
                            {
                                'ranParameter-value': 'RRC State Changed To'
                            }
                        )
                    },
                    {
                        "ranParameter-ID": 21503,
                        "ranParameter-Definition": {
                            "ranParameter-Definition-Choice": (
                                "choiceSTRUCTURE",
                                {
                                    "ranParameter-STRUCTURE": [
                                        {
                                            "ranParameter-ID": 21504,
                                            "ranParameter-name": "Primary Cell of MCG - NR Cell",
                                            "ranParameter-Definition": {
                                                "ranParameter-Definition-Choice": (
                                                    "choiceLIST",
                                                    {
                                                        "ranParameter-List": [
                                                            {
                                                                "ranParameter-ID": 10001,
                                                                "ranParameter-name": "NR CGI"
                                                            },
                                                            {
                                                                "ranParameter-ID": 10101,
                                                                "ranParameter-name": "Reported NR RRC Measurements",
                                                                "ranParameter-Definition": {
                                                                    "ranParameter-Definition-Choice": (
                                                                        "choiceSTRUCTURE",
                                                                        {
                                                                            "ranParameter-STRUCTURE": [
                                                                                {
                                                                                    "ranParameter-ID": 10102,
                                                                                    "ranParameter-name": "Cell Results",
                                                                                    "ranParameter-Definition": {
                                                                                        "ranParameter-Definition-Choice": (
                                                                                            "choiceSTRUCTURE",
                                                                                            {
                                                                                                "ranParameter-STRUCTURE": [
                                                                                                    {
                                                                                                        "ranParameter-ID": 10106,
                                                                                                        "ranParameter-name": "CSI-RS Results",
                                                                                                        "ranParameter-Definition": {
                                                                                                            "ranParameter-Definition-Choice": (
                                                                                                                "choiceLIST",
                                                                                                                {
                                                                                                                    "ranParameter-List": [
                                                                                                                        {
                                                                                                                            "ranParameter-ID": 12501,
                                                                                                                            "ranParameter-name": "RSRP"
                                                                                                                        },
                                                                                                                        {
                                                                                                                            "ranParameter-ID": 12502,
                                                                                                                            "ranParameter-name": "RSRQ"
                                                                                                                        },
                                                                                                                        {
                                                                                                                            "ranParameter-ID": 12503,
                                                                                                                            "ranParameter-name": "SINR"
                                                                                                                        }
                                                                                                                    ]
                                                                                                                }
                                                                                                            )
                                                                                                        }
                                                                                                    }
                                                                                                ]
                                                                                            }
                                                                                        )
                                                                                    }
                                                                                }
                                                                            ]
                                                                        }
                                                                    )
                                                                }
                                                            }
                                                        ]
                                                    }
                                                )
                                            }
                                        }
                                    ]
                                }
                            )
                        }
                    },
                   {
                    "ranParameter-ID": 21528,
                    "ranParameter-Definition": {
                        "ranParameter-Definition-Choice": (
                            "choiceLIST",
                            {
                                "ranParameter-List": [
                                    {
                                        "ranParameter-ID": 21529,
                                        "ranParameter-name": "Neighbor Cell Item",
                                        "ranParameter-Definition": {
                                            "ranParameter-Definition-Choice": (
                                                "choiceSTRUCTURE",
                                                {
                                                    "ranParameter-STRUCTURE": [
                                                        {
                                                            "ranParameter-ID": 21530,
                                                            "ranParameter-name": "CHOICE Neighbor Cell",
                                                            "ranParameter-Definition": {
                                                                "ranParameter-Definition-Choice": (
                                                                    "choiceSTRUCTURE",
                                                                    {
                                                                        "ranParameter-STRUCTURE": [
                                                                            {
                                                                                "ranParameter-ID": 21531,
                                                                                "ranParameter-name": "NR Cell",
                                                                                "ranParameter-Definition": {
                                                                                    "ranParameter-Definition-Choice": (
                                                                                        "choiceSTRUCTURE",
                                                                                        {
                                                                                            "ranParameter-STRUCTURE": [
                                                                                                {
                                                                                                    "ranParameter-ID": 10001,
                                                                                                    "ranParameter-name": "NR CGI"
                                                                                                },
                                                                                                {
                                                                                                    "ranParameter-ID": 10101,
                                                                                                    "ranParameter-name": "Reported NR RRC Measurements",
                                                                                                    "ranParameter-Definition": {
                                                                                                        "ranParameter-Definition-Choice": (
                                                                                                            "choiceSTRUCTURE",
                                                                                                            {
                                                                                                                "ranParameter-STRUCTURE": [
                                                                                                                    {
                                                                                                                        "ranParameter-ID": 10102,
                                                                                                                        "ranParameter-name": "Cell Results",
                                                                                                                        "ranParameter-Definition": {
                                                                                                                            "ranParameter-Definition-Choice": (
                                                                                                                                "choiceSTRUCTURE",
                                                                                                                                {
                                                                                                                                    "ranParameter-STRUCTURE": [
                                                                                                                                        {
                                                                                                                                            "ranParameter-ID": 10106,
                                                                                                                                            "ranParameter-name": "CSI-RS Results",
                                                                                                                                            "ranParameter-Definition": {
                                                                                                                                                "ranParameter-Definition-Choice": (
                                                                                                                                                    "choiceLIST",
                                                                                                                                                    {
                                                                                                                                                        "ranParameter-List": [
                                                                                                                                                            {
                                                                                                                                                                "ranParameter-ID": 12501,
                                                                                                                                                                "ranParameter-name": "RSRP"
                                                                                                                                                            },
                                                                                                                                                            {
                                                                                                                                                                "ranParameter-ID": 12502,
                                                                                                                                                                "ranParameter-name": "RSRQ"
                                                                                                                                                            },
                                                                                                                                                            {
                                                                                                                                                                "ranParameter-ID": 12503,
                                                                                                                                                                "ranParameter-name": "SINR"
                                                                                                                                                            }
                                                                                                                                                        ]
                                                                                                                                                    }
                                                                                                                                                )
                                                                                                                                            }
                                                                                                                                        }
                                                                                                                                    ]
                                                                                                                                }
                                                                                                                            )
                                                                                                                        }
                                                                                                                    }
                                                                                                                ]
                                                                                                            }
                                                                                                        )
                                                                                                    }
                                                                                                }
                                                                                            ]
                                                                                        }
                                                                                    )
                                                                                }
                                                                            }
                                                                        ]
                                                                    }
                                                                )
                                                            }
                                                        }
                                                    ]
                                                }
                                            )
                                        }
                                    }
                                ]
                            }
                        )
                    }
                }
                ]
            }
        )
    }
        base_dir = os.path.dirname(__file__)

        schema_files = [
            os.path.join(base_dir, "E2SM-RC-R003-v03.00.asn1"),
            os.path.join(base_dir, "E2SM-R003-v03.00.asn1")
        ]
        e2sm_rc = asn1tools.compile_files(schema_files, codec="per")

        encoded_et = e2sm_rc.encode("E2SM-RC-EventTrigger-Format4", eventtrigger)
        enc_bytes_et = list(encoded_et)
        
        encoded_ad = e2sm_rc.encode("E2SM-RC-ActionDefinition", action_definition)
        enc_bytes_ad = list(encoded_ad)

        return {
            "SubscriptionId":"",
            "ClientEndpoint": {
                "Host":"service-ricxapp-xappstochastic-http.ricxapp",
                "HTTPPort":8080,
                "RMRPort":4560
            },
            "Meid":inventory_name, 
            "RANFunctionID":1,
            "E2SubscriptionDirectives":{ # Optional
                "E2TimeoutTimerValue":2, # Default = 2
                "E2RetryCount":2, # Default = 2
                "RMRRoutingNeeded":True # Default = True
            },
            "SubscriptionDetails":[ # Can make multiple subscriptions
                {
                    "XappEventInstanceId":subscription_transaction_id, # "Transaction id"
                    "EventTriggers": enc_bytes_et,
                    "ActionToBeSetupList":[
                        {
                            "ActionID": 0,
                            "ActionType": "report", # Default = "report"
                            "ActionDefinition": enc_bytes_ad, # Default = [0]
                            "SubsequentAction":{
                                "SubsequentActionType":"continue",
                                "TimeToWait":"w10ms" # Default = "zero"
                            }
                        }
                    ]
                }
            ]
        }
        

