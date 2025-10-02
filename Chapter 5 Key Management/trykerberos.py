#The codes shows how kerberos cna be implemented. 
#Setup a class as for the kerberos server
# call it back from Alice to bob

import secrets

class KerberosServer:
    def __init__(self):
        # Secret keys for AS and TGS (normally stored securely)
        self.AS_SECRET_KEY = "AS_SECRET"
        self.TGS_SECRET_KEY = "TGS_SECRET"
        self.service_keys = {"Bob": "BOB_SECRET"}  # Service Bob's secret key

    def authenticate_client(self, client_name):
        """Step 1-2: Authentication Server (AS) issues TGT to Alice"""
        tgt_session_key = secrets.token_hex(16)  # Generate session key for TGS
        tgt = {"client": client_name, "session_key": tgt_session_key}
        return tgt, tgt_session_key  # Return TGT and session key for TGS

    def issue_service_ticket(self, client_name, tgt, service_name):
        """Step 3-4: Ticket Granting Server (TGS) issues service ticket"""
        if tgt["client"] != client_name:
            raise ValueError("TGT is invalid or expired!")

        service_session_key = secrets.token_hex(16)  # Generate session key for service
        service_ticket = {
            "client": client_name,
            "session_key": service_session_key,
            "service": service_name
        }

        return service_ticket, service_session_key  # Return ticket for Bob

    def verify_service_ticket(self, ticket, service_name):
        """Step 5-6: Service verifies Alice's ticket and grants access"""
        if ticket["service"] != service_name:
            raise ValueError("Invalid service ticket!")

        print(f"Access granted to {ticket['client']} for {service_name}!")


class KerberosClient:
    def __init__(self, client_name, kerberos_server):
        self.client_name = client_name
        self.server = kerberos_server
        self.tgt = None
        self.tgt_session_key = None

    def request_tgt(self):
        """Alice requests TGT from AS"""
        self.tgt, self.tgt_session_key = self.server.authenticate_client(self.client_name)
        print(f"Alice received TGT and session key: {self.tgt_session_key}")

    def request_service_ticket(self, service_name):
        """Alice requests a service ticket from TGS"""
        if not self.tgt:
            raise ValueError("No TGT available, request it first!")
        
        service_ticket, service_session_key = self.server.issue_service_ticket(
            self.client_name, self.tgt, service_name
        )
        print(f"Alice received service ticket and session key for {service_name}: {service_session_key}")
        return service_ticket  # Return ticket for Bob


# Simulating Kerberos Authentication
kerberos_server = KerberosServer()
alice = KerberosClient("Alice", kerberos_server)

# Step 1-2: Alice requests TGT from AS
alice.request_tgt()

# Step 3-4: Alice requests a service ticket for Bob (server)
ticket_for_bob = alice.request_service_ticket("Bob")

# Step 5-6: Bob verifies the ticket and grants access
kerberos_server.verify_service_ticket(ticket_for_bob, "Bob")

