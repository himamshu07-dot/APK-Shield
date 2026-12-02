class TransactionSimulator:

    def __init__(self):
        self.transactions = []

    def create_transaction(self, sender, receiver, amount):
        if amount <= 0:
            raise ValueError("Amount must be greater than zero")

        transaction = {
            "sender": sender,
            "receiver": receiver,
            "amount": amount,
            "status": "PENDING"
        }

        self.transactions.append(transaction)
        return transaction

    def get_transactions(self):
        return self.transactions