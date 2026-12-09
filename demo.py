from scenario import exercise

bad, changed, rejected, old, new = exercise()
assert bad == {'error': 'invalid budget profile'} and changed == {'revision': 2, 'budget': 6, 'inflight': 12}
assert rejected == {'error': 'byte budget exhausted'}
assert old == ({'size': 12, 'revision': 1}, bytes(range(12)))
assert new == ({'size': 6, 'revision': 2}, bytes(range(6)))
print(f'Shrank to {changed["budget"]} bytes while {changed["inflight"]} were admitted: {rejected["error"]}')
print(f'Original TCP session completed revision {old[0]["revision"]} frame, then read revision {new[0]["revision"]} frame {new[1].hex()}')
