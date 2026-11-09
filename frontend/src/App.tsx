import { BrowserRouter, Link, Route, Routes } from 'react-router';
import { AuthProvider, RequireAdmin, RequireAuth } from './auth';
import Layout from './components/Layout';
import { Empty } from './components/ui';
import Alerts from './pages/Alerts';
import Login from './pages/Login';
import Overview from './pages/Overview';
import Requests from './pages/Requests';
import Rules from './pages/Rules';
import Users from './pages/Users';
import Account from './pages/Account';

function NotFound() {
  return <div className="card"><Empty>Страница не найдена. <Link to="/">На обзор</Link></Empty></div>;
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<RequireAuth><Layout /></RequireAuth>}>
            <Route index element={<Overview />} />
            <Route path="requests" element={<Requests />} />
            <Route path="alerts" element={<Alerts />} />
            <Route path="rules" element={<Rules />} />
            <Route path="users" element={<RequireAdmin><Users /></RequireAdmin>} />
            <Route path="account" element={<Account />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
