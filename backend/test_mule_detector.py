
from mule_detector import MuleDetector

detector = MuleDetector()

detector.add_transaction("A001", "MULE01", 5000)
detector.add_transaction("A002", "MULE01", 3000)
detector.add_transaction("MULE01", "B001", 4000)
detector.add_transaction("MULE01", "B002", 4000)

print("GRAPH DATA:")
print(detector.get_graph_data())

print("\nSUSPICIOUS ACCOUNTS:")
print(detector.detect_mule_accounts())
