default:
	python -m malpa.main \
	    --language examples/languages/minimal_network.mal \
	    --model examples/models/netsec-classic-network-model.json \
	    --patterns examples/patterns/patterns_simple.json \
	    --simulations 5

mitigate:
	python -m malpa.main \
	    --language examples/languages/minimal_network.mal \
	    --model examples/models/netsec-classic-network-model.json \
	    --patterns examples/patterns/patterns_simple.json \
	    --simulations 5 \
	    --apply-mitigations
