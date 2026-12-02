
import networkx as nx


class MuleDetector:

    def __init__(self):
        self.graph = nx.DiGraph()

    def add_transaction(self, sender, receiver, amount):

        if not sender or not receiver:
            raise ValueError("Sender and receiver are required")

        if amount <= 0:
            raise ValueError("Amount must be positive")

        self.graph.add_edge(
            sender,
            receiver,
            amount=float(amount)
        )

    def detect_mule_accounts(self):

        suspicious_accounts = []

        for account in self.graph.nodes():

            incoming = self.graph.in_degree(account)
            outgoing = self.graph.out_degree(account)

            total_in = sum(
                data["amount"]
                for _, _, data in self.graph.in_edges(
                    account, data=True
                )
            )

            total_out = sum(
                data["amount"]
                for _, _, data in self.graph.out_edges(
                    account, data=True
                )
            )

            # Multiple incoming and outgoing transactions
            if incoming >= 2 and outgoing >= 2:

                suspicious_accounts.append({
                    "account": account,
                    "incoming_transactions": incoming,
                    "outgoing_transactions": outgoing,
                    "total_received": total_in,
                    "total_sent": total_out,
                    "reason": "Multiple incoming and outgoing transactions"
                })

        return suspicious_accounts

    def get_graph_data(self):

        return {
            "nodes": [
                {"id": node, "label": node}
                for node in self.graph.nodes()
            ],

            "edges": [
                {
                    "from": sender,
                    "to": receiver,
                    "amount": data["amount"]
                }
                for sender, receiver, data
                in self.graph.edges(data=True)
            ]
        }
