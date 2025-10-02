import secrets

class KerberosServer:
    def __init__(self):
        self.AS_SECRET_KEY = "AS_SECRET"
        self.TGS_SECRET_KEY = "TGS_SECRET"
        self.service_keys = {"Bob": "BOB_SECRET"}

    def authenticate_client(self, client_name):
        #we want to create session key tgt to be sent to alice
        #create session key
        tgt_session_key = secrets.token_hex(16)
        tgt = {"client": client_name, "session_key": tgt_session_key}
        return tgt, tgt_session_key
    
    def issue_service_ticket(self, client_name, tgt, service_name):
        #We are going to ask TGS for Bob based on the previous parameter given
        #we want to TGS to issue service ticket for bob connection
        #we need to check out tgt is vlaid or not
        if tgt ["client"] != client_name:
            raise ValueError("TGT is expired or invalid")
        
        service_session_key = secrets.token_hex(16)
        service_ticket = {
            "client": client_name,
            "session_key": service_session_key,
            "service": service_name
        }

        return service_ticket, service_session_key
    
    def verify_service_ticket(self, ticket, service_name):
        if ticket["service"] != service_name:
            raise ValueError("Invalid service ticket")
        
        print (f"Access granted to {ticket['client']} for {service_name}!")

class KerberosClient:
    def __init__(self, client_name, kerberos_server):
        self.client_name = client_name
        self.server = kerberos_server
        self.tgt = None
        self.tgt_session_key = None

    def request_tgt(self):
        #Alice request tgt from AS
        self.tgt, self.tgt_session_key = self.server.authenticate_client(self.client_name)
        print (f"Alice receive TGT and session key: {self.tgt_session_key}")

    def request_service_ticket(self, service_name):
        #alice request for servcie ticket from TGS server
        if not self.tgt:
            raise ValueError("TGT is not available")
        
        service_ticket, service_session_key = self.server.issue_service_ticket(self.client_name, self.tgt, service_name)

        print (f" Alice received service ticket and session key {service_name} : {service_session_key}")

        return service_ticket


#simulate authetication
kerberos_server = KerberosServer()
alice = KerberosClient("Alice", kerberos_server)

#alice contact TGS from AS
alice.request_tgt()

#alice request ticket for Bob from the server
ticket_for_bob = alice.request_service_ticket("Bob")

#verifies the ticket
kerberos_server.verify_service_ticket(ticket_for_bob, "Bob")