import asyncio
import time

class GlobalRoute:
    def __init__(self, order):
        if not order or len(set(order)) != len(order):
            raise ValueError("Expected distinct proposers")
        self.order = tuple(order)
        self.index = 0
        self.changed = asyncio.Event()
        self.switches = []

    async def certify(self, attempt, fact, row, deadline, timeout):
        while deadline > time.monotonic():
            index = self.index
            node = self.order[index]
            changed = self.changed
            remaining = deadline-time.monotonic()
            # Expiry at the individual request deadline is not evidence of a full proposer timeout.
            full = remaining >= timeout
            task = asyncio.create_task(attempt(fact,node,row,min(timeout,remaining)))
            notice = asyncio.create_task(changed.wait())
            try:
                await asyncio.wait((task,notice),return_when=asyncio.FIRST_COMPLETED)
                if index != self.index:
                    continue
                result = task.result()
                if result:
                    return result
                error = row['attempts'][-1].get('error','').lower()
                if not full or not ('timeout' in error or 'expired' in error) or index+1 == len(self.order):
                    return None
                self.index += 1
                self.switches.append(dict(at=time.monotonic(),old=node,new=self.order[self.index],message=fact['message_id']))
                self.changed = asyncio.Event()
                changed.set()
            finally:
                for t in (task,notice):
                    if not t.done():t.cancel()
                await asyncio.gather(task,notice,return_exceptions=True)
        return None
